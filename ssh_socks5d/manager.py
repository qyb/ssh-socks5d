"""连接管理器：主隧道与退役隧道池的建立、切换与关闭。

主隧道承接全部新请求，例行探测失败一次即降级进入退役池并立即并行
构建新隧道（make-before-break）；退役隧道继续服务在途业务，由独立
检查循环以固定间隔探测，连续三次失败才真正关闭。每次登录成功后为
当前连接分配递增编号，业务请求与探测凭编号识别过期事件。业务和
探测都通过当前连接的 open_connection() 打开独立通道，互不影响。
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass, field

import asyncssh

from . import mux, obfs_proto
from . import relay as relay_mod
from . import socks5
from .ssh_config import SSHSettings

logger = logging.getLogger("ssh_socks5d.manager")

# 状态机
NORMAL = "NORMAL"
DEGRADED = "DEGRADED"
REBUILDING = "REBUILDING"
STOPPED = "STOPPED"

_FATAL_AUTH_ERRORS = (asyncssh.PermissionDenied, asyncssh.HostKeyNotVerifiable)


class FatalError(Exception):
    """必须报告原因并退出的错误，禁止无限重试。"""


class StopRequested(Exception):
    """主动退出。"""


class AcquireError(Exception):
    """请求无法获得转发通道，reply 为 SOCKS5 错误码。"""

    def __init__(self, reply: int, reason: str) -> None:
        super().__init__(reason)
        self.reply = reply


class StaleChannel(Exception):
    """通道打开成功但已不属于当前可用连接。"""


@dataclass
class ProbeTarget:
    host: str
    port: int


@dataclass
class Timings:
    """全部超时与间隔参数，均为首版建议值。"""

    login_timeout: float = 15.0
    connect_timeout: float = 15.0    # 业务建连
    probe_timeout: float = 6.0       # 探测建连
    probe_interval: float = 30.0     # 距最近一次通道成功后发起探测
    recheck_step: float = 12.0       # 降级状态下复查间隔
    close_grace: float = 3.0         # 正常关闭旧连接的等待上限
    queue_capacity: int = 128
    queue_wait: float = 25.0         # 自收到完整 CONNECT 起的排队上限
    login_backoffs: tuple = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)
    stable_reset: float = 60.0       # 稳定运行后重置登录退避
    max_tunnels: int = 5             # 并发隧道上限（1 主 + 退役池）
    retire_failure_threshold: int = 3  # 退役隧道连续检查失败次数阈值
    retire_check_interval: float = 12.0  # 退役隧道检查间隔
    switch_min_interval: float = 30.0  # 两次切换之间的最小间隔（防持续故障时翻滚）


@dataclass
class QueueEntry:
    deadline: float
    reader: asyncio.StreamReader
    event: asyncio.Event = field(default_factory=asyncio.Event)
    gone: bool = False  # 客户端提前离开或违规发送数据


@dataclass
class RetiringConn:
    """降级后的旧隧道: 保留在途业务, 由检查循环判定最终关闭."""

    conn: object
    conn_id: int
    fails: int = 0
    task: asyncio.Task | None = None


class ConnectionManager:
    """状态机与转发通道的调度中枢。"""

    def __init__(
        self,
        settings: SSHSettings | obfs_proto.ObfsClientConfig,
        auth_options,
        probes: list[ProbeTarget],
        timings: Timings | None = None,
        clock=time.monotonic,
        connect_factory=None,
    ) -> None:
        self._settings = settings
        self._proto = (
            "HTTP-OBFS" if isinstance(settings, obfs_proto.ObfsClientConfig) else "SSH"
        )
        self._auth = auth_options
        assert probes, "至少需要一个探测目标"
        self._probes = probes
        self._t = timings or Timings()
        self._clock = clock
        self._connect_factory = connect_factory

        self._state = REBUILDING  # 初始视为排队状态，登录并验证后放行
        self._conn = None
        self._conn_id = 0
        self._conn_seq = 0
        self._retiring: dict[int, RetiringConn] = {}
        self._active_relays: dict[int, int] = {}  # conn_id -> 在途业务会话数
        self._last_success = clock()
        self._failure_count = 0
        self._pending_probe: asyncio.Task | None = None
        self._probe_index = 0
        self._probe_success_logged = 0  # 每条连接只详录前几次成功探测
        self._rebuild_total = 0
        # 上次切换时刻，用于最小间隔节流；初始回退一个间隔，首次切换不被拦
        self._last_switch = clock() - self._t.switch_min_interval
        self._login_success_at: float | None = None
        self._login_backoff_index = 0

        self._queue: deque[QueueEntry] = deque()
        self._queue_watchdogs: set[asyncio.Task] = set()
        self._inflight_opens: set[asyncio.Task] = set()
        self._session_tasks: set[asyncio.Task] = set()
        self._watchers: set[asyncio.Task] = set()
        self._background: set[asyncio.Task] = set()

        self._stop_event = asyncio.Event()
        self._sched_event = asyncio.Event()    # 探测调度与状态变化唤醒
        self._stopped = False
        self._fatal: FatalError | None = None

        self._queue_timeouts = 0

    # ---------- 对外接口 ----------

    @property
    def stopped(self) -> bool:
        return self._stopped

    @property
    def state(self) -> str:
        return self._state

    def request_stop(self) -> None:
        """主动退出：设置停止标志后不再触发重连。"""
        if self._stopped:
            return
        logger.info("收到停止信号，开始退出")
        self._stopped = True
        self._state = STOPPED
        self._stop_event.set()
        self._sched_event.set()
        for entry in list(self._queue):
            entry.event.set()
        self._queue.clear()
        for cid in list(self._retiring):
            self._close_retiring(cid, "服务停止，关闭")
        for task in self._collect_tasks():
            task.cancel()

    async def run(self) -> None:
        """初始登录并验证，常驻直至停止或发生致命错误。"""
        self._spawn(self._probe_loop())
        try:
            conn = await self._login()
            conn_id = self._adopt(conn)
            ready = await self._verify_probe(conn, conn_id)
            self._enter_ready(ready)
            self._release_queue()
            logger.info("服务就绪，状态 %s", self._state)
            await self._stop_event.wait()
        finally:
            self._shutdown()

    async def acquire(
        self, reader: asyncio.StreamReader, deadline: float
    ) -> tuple:
        """业务请求获得当前连接与编号；重建期间按到达顺序排队。"""
        if self._can_allocate():
            return self._conn, self._conn_id
        if len(self._queue) >= self._t.queue_capacity:
            raise AcquireError(socks5.REP_GENERAL_FAILURE, "queue full")
        entry = QueueEntry(deadline=deadline, reader=reader)
        self._queue.append(entry)
        logger.info("请求排队 depth=%d", len(self._queue))
        watchdog = asyncio.ensure_future(self._watch_client_gone(entry))
        self._queue_watchdogs.add(watchdog)
        watchdog.add_done_callback(self._queue_watchdogs.discard)
        try:
            while True:
                if self._stopped:
                    raise AcquireError(socks5.REP_GENERAL_FAILURE, "service stopped")
                if entry.gone:
                    raise AcquireError(socks5.REP_GENERAL_FAILURE, "client left")
                if self._can_allocate():
                    return self._conn, self._conn_id
                remaining = entry.deadline - self._clock()
                if remaining <= 0:
                    self._queue_timeouts += 1
                    logger.info("请求排队超时 total=%d", self._queue_timeouts)
                    raise AcquireError(
                        socks5.REP_GENERAL_FAILURE, "queue timeout"
                    )
                try:
                    await asyncio.wait_for(entry.event.wait(), timeout=remaining)
                except asyncio.TimeoutError:
                    pass
        finally:
            self._detach(entry)
            watchdog.cancel()

    def _detach(self, entry: QueueEntry) -> None:
        try:
            self._queue.remove(entry)
        except ValueError:
            pass

    async def _watch_client_gone(self, entry: QueueEntry) -> None:
        """排队期间客户端不应发送任何字节；EOF 或数据都视为离开。"""
        try:
            data = await entry.reader.read(1)
        except Exception:  # noqa: BLE001
            data = b""
        entry.gone = True
        entry.event.set()
        _ = data

    def _can_allocate(self) -> bool:
        return (
            not self._stopped
            and self._state in (NORMAL, DEGRADED)
            and self._conn is not None
        )

    async def open_channel(
        self, conn, conn_id: int, host: str, port: int, timeout: float
    ) -> tuple:
        """以限时打开 direct-tcpip 通道，并在成功后核对连接编号。"""
        task = asyncio.current_task()
        assert task is not None
        self._inflight_opens.add(task)
        try:
            try:
                reader, writer = await asyncio.wait_for(
                    conn.open_connection(host, port, encoding=None), timeout
                )
            except asyncio.TimeoutError as exc:
                raise AcquireError(
                    socks5.REP_TTL_EXPIRED, "channel open timeout"
                ) from exc
        finally:
            self._inflight_opens.discard(task)
        if conn_id != self._conn_id or self._state in (REBUILDING, STOPPED):
            # 迟到的成功结果也必须关闭。
            relay_mod.close_writer(writer)
            raise StaleChannel("stale connection for channel")
        return reader, writer

    def note_channel_success(self, conn_id: int) -> None:
        """任一业务或探测通道打开成功：清零并恢复正常。"""
        if conn_id != self._conn_id or self._state in (REBUILDING, STOPPED):
            return
        self._last_success = self._clock()
        if self._state != NORMAL:
            logger.info("通道打开成功，恢复 NORMAL (conn #%d)", conn_id)
            self._state = NORMAL
            self._failure_count = 0
        self._sched_event.set()

    def note_business_timeout(self, conn_id: int) -> None:
        """业务建连超时可提前触发首轮探测；单个业务失败不计入失败次数。"""
        if conn_id != self._conn_id or self._state != NORMAL:
            return
        if self._pending_probe is not None and not self._pending_probe.done():
            return
        logger.info("业务建连超时，提前触发探测")
        self._start_probe()

    def spawn_relay(
        self,
        conn_id: int,
        socks_reader: asyncio.StreamReader,
        socks_writer: asyncio.StreamWriter,
        chan_reader: asyncio.StreamReader,
        chan_writer: asyncio.StreamWriter,
    ) -> asyncio.Task:
        """登记并启动一条双向转发会话，供重建时统一取消与退役关闭判定。"""
        self._active_relays[conn_id] = self._active_relays.get(conn_id, 0) + 1
        task = asyncio.ensure_future(
            self._relay_entry(conn_id, socks_reader, socks_writer,
                              chan_reader, chan_writer)
        )
        self._session_tasks.add(task)
        task.add_done_callback(self._session_tasks.discard)
        return task

    async def _relay_entry(self, conn_id, sr, sw, cr, cw) -> None:
        try:
            await relay_mod.relay(sr, sw, cr, cw)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.info("conn #%d 会话结束: %s", conn_id, type(exc).__name__)
        finally:
            self._note_relay_done(conn_id)

    def _note_relay_done(self, conn_id: int) -> None:
        """在途业务结束：退役隧道若无业务存活则立即主动关闭。"""
        count = self._active_relays.get(conn_id)
        if count is None:
            return  # 计数已被 _close_retiring 清除，无需处理
        if count > 1:
            self._active_relays[conn_id] = count - 1
            return
        self._active_relays.pop(conn_id, None)
        if conn_id in self._retiring:
            self._close_retiring(conn_id, "在途业务结束，关闭")

    # ---------- SOCKS5 会话 ----------

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """单个 SOCKS5 客户端连接的完整生命周期。"""
        try:
            try:
                request = await socks5.perform_handshake(reader, writer)
            except socks5.Socks5Error as exc:
                await socks5.send_reply(writer, exc.reply)
                return
            deadline = self._clock() + self._t.queue_wait
            try:
                conn, conn_id = await self.acquire(reader, deadline)
            except AcquireError as exc:
                await socks5.send_reply(writer, exc.reply)
                return
            try:
                chan_r, chan_w = await self.open_channel(
                    conn, conn_id, request.host, request.port,
                    self._t.connect_timeout,
                )
            except asyncio.CancelledError:
                raise
            except StaleChannel:
                await socks5.send_reply(writer, socks5.REP_GENERAL_FAILURE)
                return
            except AcquireError as exc:
                self.note_business_timeout(conn_id)
                await socks5.send_reply(writer, exc.reply)
                return
            except (
                OSError,
                asyncssh.Error,
                mux.MuxError,
                obfs_proto.ObfsProtoError,
            ) as exc:
                logger.info("建连失败: %s", type(exc).__name__)
                await socks5.send_reply(
                    writer, self._reply_from_channel_error(exc)
                )
                return
            self.note_channel_success(conn_id)
            await socks5.send_reply(writer, socks5.REP_SUCCEEDED)
            await self.spawn_relay(conn_id, reader, writer, chan_r, chan_w)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.info("会话异常: %s", type(exc).__name__)
        finally:
            relay_mod.close_writer(writer)

    @staticmethod
    def _reply_from_channel_error(exc: Exception) -> int:
        """把远端通道打开失败映射为可确定的 SOCKS5 错误码."""
        if isinstance(exc, mux.MuxOpenError):
            return exc.reply
        if isinstance(exc, asyncssh.ChannelOpenError):
            if exc.code == 1:  # administratively prohibited
                return socks5.REP_NOT_ALLOWED
            if exc.code == 2:  # 远端建连失败
                return socks5.REP_CONNECTION_REFUSED
        return socks5.REP_GENERAL_FAILURE

    # ---------- 探测调度 ----------

    def _start_probe(self) -> None:
        if self._pending_probe is not None and not self._pending_probe.done():
            return  # 并发触发合并
        index = self._probe_index % len(self._probes)
        target = self._probes[index]
        self._probe_index += 1
        started = self._clock()
        self._pending_probe = asyncio.ensure_future(
            self._run_probe(target, index, started)
        )

    async def _probe_once(self, conn, target: ProbeTarget) -> None:
        if hasattr(conn, "probe"):
            await asyncio.wait_for(
                conn.probe(target.host, target.port),
                self._t.probe_timeout,
            )
            return
        reader, writer = await asyncio.wait_for(
            conn.open_connection(target.host, target.port, encoding=None),
            self._t.probe_timeout,
        )
        writer.close()  # 成功后立即关闭，不发送应用数据

    async def _run_probe(
        self, target: ProbeTarget, index: int, started: float
    ) -> None:
        conn, conn_id = self._conn, self._conn_id
        if conn is None:
            return  # 切换窗口期：主隧道已让位，本次探测作废
        ok = False
        failure = "timeout"
        try:
            await self._probe_once(conn, target)
            ok = True
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            pass
        except mux.MuxOpenError as exc:
            failure = f"probe failed ({exc.reply})"
        except asyncssh.ChannelOpenError as exc:
            failure = f"channel open refused ({exc.code})"
        except (
            OSError,
            asyncssh.Error,
            mux.MuxError,
            obfs_proto.ObfsProtoError,
        ) as exc:
            failure = type(exc).__name__
        elapsed = self._clock() - started
        self._on_probe_result(conn_id, index, ok, failure, started, elapsed)

    def _on_probe_result(
        self, conn_id: int, index: int, ok: bool, failure: str,
        started: float, elapsed: float,
    ) -> None:
        # 过期事件丢弃：连接已更换、正在重建，或在最近一次成功之前发起。
        if conn_id != self._conn_id or self._state in (REBUILDING, STOPPED):
            logger.info("丢弃过期探测结果 conn #%d", conn_id)
            return
        if started < self._last_success:
            logger.info("忽略在最近成功之前发起的探测失败")
            return
        if ok:
            if self._probe_success_logged < 3:
                self._probe_success_logged += 1
                logger.info("探测 target[%d] 成功，耗时 %.2fs", index, elapsed)
            else:
                logger.debug("探测 target[%d] 成功，耗时 %.2fs", index, elapsed)
            self.note_channel_success(conn_id)
            return
        logger.info(
            "探测 target[%d] 失败 (%s，%.2fs)，降级主隧道并构建新隧道",
            index, failure, elapsed,
        )
        self._demote_and_build("主隧道探测失败")

    async def _probe_loop(self) -> None:
        """按单调时钟安排探测；休眠唤醒后只补做一次到期探测。"""
        while not self._stopped:
            if self._state == REBUILDING:
                await self._sched_event.wait()
                self._sched_event.clear()
                continue
            if self._pending_probe is not None and not self._pending_probe.done():
                try:
                    await self._pending_probe
                except asyncio.CancelledError:
                    if self._stopped:
                        raise
                continue
            now = self._clock()
            next_t = self._last_success + self._t.probe_interval
            delay = next_t - now
            if delay > 0:
                await self._sleep_sched(delay)
                continue
            self._start_probe()

    async def _sleep_sched(self, delay: float) -> None:
        try:
            await asyncio.wait_for(self._sched_event.wait(), timeout=delay)
        except asyncio.TimeoutError:
            pass
        self._sched_event.clear()

    # ---------- make-before-break 切换 ----------

    def _demote_and_build(self, reason: str) -> None:
        """主隧道一次探测失败：降级进退役池并立即并行构建新隧道。

        旧隧道不关闭，在途业务继续转发；由退役检查循环决定其最终关闭。
        持续故障时以 switch_min_interval 节流，避免隧道无限翻滚。
        """
        if self._stopped or self._state == REBUILDING:
            return
        now = self._clock()
        if now - self._last_switch < self._t.switch_min_interval:
            logger.info("距上次切换不足 %.0fs，保持当前主隧道", self._t.switch_min_interval)
            return
        self._last_switch = now
        old_conn, old_id = self._conn, self._conn_id
        self._state = REBUILDING
        self._conn = None
        self._conn_id = 0
        self._cancel_probe()
        self._sched_event.set()
        if old_conn is not None:
            self._retire(old_conn, old_id)
        self._rebuild_total += 1
        logger.info(
            "开始第 %d 次切换 (%s)，新请求排队",
            self._rebuild_total, reason,
        )
        self._spawn(self._build_tunnel())

    def _on_primary_lost(self, conn_id: int) -> None:
        """主隧道意外断开：旧隧道无法保留，直接构建新隧道（不受节流限制）。"""
        if self._stopped or self._state == REBUILDING:
            return
        self._last_switch = self._clock()
        self._state = REBUILDING
        self._conn = None
        self._conn_id = 0
        self._cancel_probe()
        self._sched_event.set()
        self._rebuild_total += 1
        logger.info("开始第 %d 次切换 (连接断开)，新请求排队", self._rebuild_total)
        self._spawn(self._build_tunnel())

    async def _build_tunnel(self) -> None:
        """登录新隧道并验证，随后按到达顺序放行排队请求。"""
        try:
            conn = await self._login()
        except StopRequested:
            return
        except FatalError as exc:
            self._fatal = exc
            self._stopped = True
            self._stop_event.set()
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error("构建新隧道异常: %s", type(exc).__name__)
            return
        if self._stopped:
            return
        conn_id = self._adopt(conn)
        ready = await self._verify_probe(conn, conn_id)
        if self._stopped:
            return
        self._enter_ready(ready)
        self._release_queue()
        self._sched_event.set()
        logger.info("新隧道 #%d 就绪，状态 %s", conn_id, self._state)

    # ---------- 退役隧道池 ----------

    def _retire(self, conn, conn_id: int) -> None:
        """把降级的主隧道放入退役池；池满时先踢最老的隧道腾位。"""
        self._prune_retiring()
        while len(self._retiring) >= self._t.max_tunnels - 1:
            oldest = next(iter(self._retiring))
            self._close_retiring(oldest, "退役池已满，关闭最老隧道")
        entry = RetiringConn(conn=conn, conn_id=conn_id)
        self._retiring[conn_id] = entry
        entry.task = self._spawn(self._retire_watchdog(entry))
        logger.info("conn #%d 降级进入退役池 (retired=%d)", conn_id, len(self._retiring))

    def _prune_retiring(self) -> None:
        """清理已达到失败阈值的退役隧道，为新的退役腾位。"""
        for cid in [
            cid
            for cid, entry in self._retiring.items()
            if entry.fails >= self._t.retire_failure_threshold
        ]:
            self._close_retiring(cid, "连续探测失败，关闭")

    def _close_retiring(self, conn_id: int, reason: str) -> None:
        entry = self._retiring.pop(conn_id, None)
        if entry is None:
            return
        if entry.task is not None and not entry.task.done():
            entry.task.cancel()
        self._active_relays.pop(conn_id, None)
        try:
            entry.conn.close()
        except Exception:  # noqa: BLE001
            pass
        logger.info("conn #%d %s", conn_id, reason)

    async def _retire_watchdog(self, entry: RetiringConn) -> None:
        """定期检查退役隧道，连续三次失败才真正关闭。"""
        try:
            while not self._stopped and entry.conn_id in self._retiring:
                await self._sleep_stop(self._t.retire_check_interval)
                if self._stopped or entry.conn_id not in self._retiring:
                    return
                target = self._probes[self._probe_index % len(self._probes)]
                try:
                    await self._probe_once(entry.conn, target)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    entry.fails += 1
                    logger.info(
                        "conn #%d 探测失败 (%d/%d): %s",
                        entry.conn_id, entry.fails,
                        self._t.retire_failure_threshold, type(exc).__name__,
                    )
                    if entry.fails >= self._t.retire_failure_threshold:
                        self._close_retiring(entry.conn_id, "连续探测失败，关闭")
                        return
                    continue
                entry.fails = 0
                logger.debug("conn #%d 探测正常", entry.conn_id)
        except asyncio.CancelledError:
            raise

    async def _login(self):
        """复用启动时准备的凭据登录；网络故障按退避序列重试。"""
        while True:
            if self._stopped:
                raise StopRequested()
            try:
                conn = await asyncio.wait_for(
                    self._connect(), self._t.login_timeout
                )
            except asyncio.TimeoutError as exc:
                await self._login_backoff("登录超时", exc)
                continue
            except _FATAL_AUTH_ERRORS as exc:
                raise FatalError(str(exc) or type(exc).__name__) from exc
            except (
                OSError,
                asyncssh.Error,
                mux.MuxError,
                obfs_proto.ObfsProtoError,
            ) as exc:
                await self._login_backoff(type(exc).__name__, exc)
                continue
            self._login_success_at = self._clock()
            return conn

    async def _default_connect(self):
        settings = self._settings
        if isinstance(settings, obfs_proto.ObfsClientConfig):
            return await mux.connect_obfs_session(settings)
        kwargs: dict = {}
        if settings.keepalive_interval is not None:
            kwargs["keepalive_interval"] = settings.keepalive_interval
        if settings.keepalive_count_max is not None:
            kwargs["keepalive_count_max"] = settings.keepalive_count_max
        if settings.user_known_hosts:
            kwargs["known_hosts"] = settings.user_known_hosts
        return await asyncssh.connect(
            settings.hostname,
            port=settings.port,
            username=settings.user,
            client_keys=self._auth.client_keys,
            client_certs=self._auth.client_certs,
            agent_path=self._auth.agent_path,
            config=None,  # 配置已自行解析，避免重复加载与代理选项生效
            **kwargs,
        )

    async def _connect(self):
        if self._connect_factory is not None:
            return await self._connect_factory(self._settings, self._auth)
        return await self._default_connect()

    async def _login_backoff(self, reason: str, exc: Exception) -> None:
        if self._login_success_at is not None:
            if self._clock() - self._login_success_at >= self._t.stable_reset:
                self._login_backoff_index = 0
        backoffs = self._t.login_backoffs
        delay = backoffs[min(self._login_backoff_index, len(backoffs) - 1)]
        self._login_backoff_index += 1
        # 补充异常详情以便排查配置问题, 例如 PSK 不匹配回落为 "HTTP upgrade rejected (status=200)".
        detail = str(exc).strip()
        if detail and detail != reason:
            reason = f"{reason}: {detail}"
        logger.warning("登录失败 (%s)，%.0f 秒后重试", reason, delay)
        await self._sleep_stop(delay)
        if self._stopped:
            raise StopRequested()

    async def _sleep_stop(self, delay: float) -> None:
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
        except asyncio.TimeoutError:
            pass

    def _adopt(self, conn) -> int:
        """登记新连接并为其分配递增编号。"""
        self._conn_seq += 1
        self._conn_id = self._conn_seq
        self._conn = conn
        self._probe_success_logged = 0
        logger.info("%s 连接已建立 (conn #%d)", self._proto, self._conn_id)
        watcher = asyncio.ensure_future(self._watch_disconnect(conn, self._conn_id))
        self._watchers.add(watcher)
        watcher.add_done_callback(self._watchers.discard)
        return self._conn_id

    async def _watch_disconnect(self, conn, conn_id: int) -> None:
        """conn.wait_closed() 确认意外断开：主隧道触发切换，退役隧道直接清理。"""
        try:
            await conn.wait_closed()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        if self._stopped:
            return
        if conn_id == self._conn_id:
            logger.warning("%s 连接意外断开 (conn #%d)", self._proto, conn_id)
            self._on_primary_lost(conn_id)
        elif conn_id in self._retiring:
            self._close_retiring(conn_id, "已断开，关闭")

    async def _verify_probe(self, conn, conn_id: int) -> bool:
        index = self._probe_index % len(self._probes)
        target = self._probes[index]
        self._probe_index += 1
        started = self._clock()
        try:
            await self._probe_once(conn, target)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            elapsed = self._clock() - started
            logger.info(
                "conn #%d 验证探测 target[%d] 失败 (%s，%.2fs)",
                conn_id, index, type(exc).__name__, elapsed,
            )
            return False
        elapsed = self._clock() - started
        logger.info(
            "conn #%d 验证探测 target[%d] 成功，耗时 %.2fs",
            conn_id, index, elapsed,
        )
        return True

    def _enter_ready(self, ready: bool) -> None:
        if ready:
            self._state = NORMAL
            self._failure_count = 0
            self._last_success = self._clock()
        else:
            # 登录成功但验证探测失败：降级，允许真实请求，例行探测继续。
            self._state = DEGRADED
            self._failure_count = 1
        self._sched_event.set()

    def _release_queue(self) -> None:
        """按到达顺序放行队列；已超时或客户端离开的条目直接淘汰。"""
        while self._queue:
            entry = self._queue[0]
            if entry.gone or entry.deadline <= self._clock():
                self._queue.popleft()
                if entry.gone:
                    pass
                else:
                    self._queue_timeouts += 1
                entry.event.set()
                continue
            logger.info("放行排队请求 depth=%d", len(self._queue))
            self._queue.popleft()
            entry.event.set()

    # ---------- 任务与清理 ----------

    def _cancel_probe(self) -> None:
        # 降级由探测任务自身触发, 不能取消自己, 否则 await 它的探测循环会被连带取消。
        task = asyncio.current_task()
        if (
            self._pending_probe is not None
            and not self._pending_probe.done()
            and self._pending_probe is not task
        ):
            self._pending_probe.cancel()
        self._pending_probe = None

    def _cancel_sessions(self) -> None:
        """取消旧连接的会话任务；等待打开的通道一并释放。"""
        for task in list(self._session_tasks):
            task.cancel()
        for task in list(self._inflight_opens):
            task.cancel()
        for task in list(self._watchers):
            task.cancel()

    def _collect_tasks(self) -> list[asyncio.Task]:
        return [
            *self._background,
            *self._session_tasks,
            *self._inflight_opens,
            *self._watchers,
            *self._queue_watchdogs,
        ]

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.ensure_future(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task

    def _shutdown(self) -> None:
        """主动退出：取消全部任务，关闭业务通道与隧道连接。"""
        self._stopped = True
        self._state = STOPPED
        self._stop_event.set()
        self._sched_event.set()
        for entry in list(self._queue):
            entry.event.set()
        self._queue.clear()
        for cid in list(self._retiring):
            self._close_retiring(cid, "服务停止，关闭")
        for task in self._collect_tasks():
            task.cancel()
        if self._conn is not None:
            self._conn.close()
        logger.info(
            "退出完成：切换 %d 次，排队超时 %d 次",
            self._rebuild_total, self._queue_timeouts,
        )
