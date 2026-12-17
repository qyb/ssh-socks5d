"""连接管理器状态机的单元测试。

用假连接与缩短的时序参数驱动真实调度循环，覆盖探测、可疑、
重建、降级与排队的关键路径。
"""

import asyncio

import asyncssh
import logging as logging_mod
import pytest

from ssh_socks5d.manager import (
    logger,
    ConnectionManager,
    ProbeTarget,
    Timings,
)
from ssh_socks5d.ssh_config import SSHSettings

FAST = Timings(
    login_timeout=0.4,
    connect_timeout=0.3,
    probe_timeout=0.1,
    probe_interval=0.2,
    recheck_step=0.06,
    rebuild_threshold=3,
    close_grace=0.05,
    queue_capacity=4,
    queue_wait=0.5,
    login_backoffs=(0.05, 0.05, 0.05),
    stable_reset=60.0,
    rebuild_intervals=(0.15, 0.15, 0.15),
)

SETTINGS = SSHSettings(hostname="host.example.org", user="tester", port=22)


class FakeWriter:
    def __init__(self) -> None:
        self.closed = False

    def write(self, data: bytes) -> None:
        pass

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None

    def write_eof(self) -> None:
        return None


class FakeReader(asyncio.StreamReader):
    pass


class FakeConn:
    """可编程的假 SSH 连接。"""

    def __init__(self, factory: "ConnFactory", mode: str = "ok") -> None:
        self.factory = factory
        self.mode = mode
        self.open_count = 0
        self.close_called = False
        self.abort_called = False
        self._closed_event = asyncio.Event()

    async def open_connection(self, host, port, encoding=None):
        self.open_count += 1
        if self.mode == "hang":
            await asyncio.sleep(3600)
        if self.mode == "refuse":
            raise asyncssh.ChannelOpenError(2, "connect failed")
        if self.mode == "conn_lost":
            raise asyncssh.ConnectionLost("fake loss")
        reader = FakeReader()
        reader.feed_data(b"")
        reader.feed_eof()
        return reader, FakeWriter()

    def close(self) -> None:
        self.close_called = True
        self._closed_event.set()

    def abort(self) -> None:
        self.abort_called = True
        self._closed_event.set()

    async def wait_closed(self) -> None:
        await self._closed_event.wait()

    def trigger_disconnect(self) -> None:
        """模拟网络层意外断开。"""
        self._closed_event.set()


class ConnFactory:
    """按序提供假连接的登录工厂。"""

    def __init__(self, modes) -> None:
        self.modes = list(modes)
        self.conns: list[FakeConn] = []
        self.calls = 0
        self.delay = 0.0

    async def __call__(self, settings, auth):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        mode = self.modes.pop(0) if self.modes else "ok"
        conn = FakeConn(self, mode)
        self.conns.append(conn)
        return conn


def make_manager(factory, timings=FAST):
    auth = type("Auth", (), {"client_keys": [], "client_certs": [],
                             "agent_path": ""})()
    return ConnectionManager(
        SETTINGS, auth, [ProbeTarget("t0", 443)],
        timings=timings, connect_factory=factory,
    )


async def wait_until(predicate, timeout=3.0):
    loop_time = asyncio.get_running_loop().time
    end = loop_time() + timeout
    while not predicate():
        remaining = end - loop_time()
        assert remaining > 0, "condition not met in time"
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_initial_login_and_verify_success():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    assert factory.calls == 1
    assert manager.state == "NORMAL"
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_verify_failure_enters_degraded():
    factory = ConnFactory(["refuse"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "DEGRADED")
    assert manager._failure_count == 1
    # 降级状态仍可分配
    conn_id = manager._conn_id
    conn, got_id = await manager.acquire(asyncio.StreamReader(), asyncio.get_running_loop().time() + 0.1)
    assert got_id == conn_id
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_probe_failure_then_success_recovers():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    # 让探测通道挂起 → 第一次探测失败进入可疑
    factory.conns[0].mode = "hang"
    await wait_until(lambda: manager.state == "SUSPECT")
    assert manager._failure_count == 1
    # 恢复探测目标 → 复查成功 → 回到正常
    factory.conns[0].mode = "ok"
    await wait_until(lambda: manager.state == "NORMAL")
    assert manager._failure_count == 0
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_three_failures_trigger_rebuild():
    factory = ConnFactory(["ok", "ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].mode = "hang"
    await wait_until(lambda: factory.calls >= 2, timeout=3.0)
    await wait_until(lambda: manager.state == "NORMAL", timeout=3.0)
    assert manager._conn_id == 2
    assert manager._rebuild_total == 1
    # 旧连接应被关闭
    assert factory.conns[0].close_called
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_disconnect_triggers_immediate_rebuild():
    factory = ConnFactory(["ok", "ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].trigger_disconnect()
    await wait_until(lambda: factory.calls >= 2)
    await wait_until(lambda: manager.state == "NORMAL")
    assert manager._conn_id == 2
    assert manager._rebuild_total == 1
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_business_success_clears_suspect():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].mode = "hang"
    await wait_until(lambda: manager.state == "SUSPECT")
    # 业务通道成功 → 立即清零恢复正常
    manager.note_channel_success(manager._conn_id)
    assert manager.state == "NORMAL"
    assert manager._failure_count == 0
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_late_probe_failure_is_ignored():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    conn_id = manager._conn_id
    last_success = manager._last_success
    # 一次在最近成功之前发起的失败探测
    manager._on_probe_result(conn_id, 0, False, "timeout",
                             started=last_success - 1.0, elapsed=0.1)
    assert manager.state == "NORMAL"
    assert manager._failure_count == 0
    # 换了连接后的过期结果同样丢弃
    manager._conn_id = conn_id + 1
    manager._on_probe_result(conn_id, 0, False, "timeout",
                             started=last_success + 5.0, elapsed=0.1)
    assert manager._failure_count == 0
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_business_timeout_triggers_probe():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].mode = "hang"
    manager.note_business_timeout(manager._conn_id)
    assert manager._pending_probe is not None
    await wait_until(lambda: manager.state == "SUSPECT")
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_acquire_queues_during_rebuild_then_released():
    factory = ConnFactory(["ok", "ok"])
    factory.delay = 0.3  # 拖长第二次登录，制造可观察的 REBUILDING 窗口
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].trigger_disconnect()
    await wait_until(lambda: manager.state == "REBUILDING", timeout=1.0)
    loop = asyncio.get_running_loop()
    result = {}
    task = asyncio.create_task(_acquire(manager, result, loop))
    await asyncio.sleep(0.05)
    assert manager._queue, "请求应处于排队状态"
    await wait_until(lambda: "conn" in result)
    assert result["conn_id"] == 2
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


async def _acquire(manager, result, loop, reader=None):
    try:
        conn, conn_id = await manager.acquire(
            reader or asyncio.StreamReader(), loop.time() + 0.5
        )
        result["conn"] = conn
        result["conn_id"] = conn_id
    except Exception as exc:  # noqa: BLE001
        result["error"] = exc


@pytest.mark.asyncio
async def test_acquire_timeout_while_rebuilding():
    # 第二次登录永久挂起，重建无法完成
    factory = ConnFactory(["ok"])

    async def hanging_second(settings, auth):
        if factory.calls >= 1:
            await asyncio.sleep(3600)
        factory.calls += 1
        return await factory(settings, auth)

    manager = make_manager(factory)
    manager._connect_factory = hanging_second
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].trigger_disconnect()
    await wait_until(lambda: manager.state == "REBUILDING")
    loop = asyncio.get_running_loop()
    result = {}
    task = asyncio.create_task(_acquire(manager, result, loop))
    await wait_until(lambda: "error" in result, timeout=2.0)
    assert isinstance(result["error"], Exception)
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_queue_full_fails_immediately():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    # 不启动 run，直接构造重建状态以测试队满
    manager._state = "REBUILDING"
    loop = asyncio.get_running_loop()
    readers = [asyncio.StreamReader() for _ in range(FAST.queue_capacity)]
    tasks = [
        asyncio.create_task(_acquire(manager, {}, loop, reader))
        for reader in readers
    ]
    await asyncio.sleep(0.05)
    with pytest.raises(Exception) as exc:
        await manager.acquire(asyncio.StreamReader(), loop.time() + 5.0)
    assert "queue full" in str(exc.value)
    for t in tasks:
        t.cancel()
    manager.request_stop()


@pytest.mark.asyncio
async def test_client_left_during_queue():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    manager._state = "REBUILDING"
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    result = {}
    task = asyncio.create_task(_acquire(manager, result, loop, reader))
    await asyncio.sleep(0.05)
    reader.set_exception(ConnectionResetError())
    await wait_until(lambda: "error" in result)
    assert isinstance(result["error"], Exception)
    manager.request_stop()


@pytest.mark.asyncio
async def test_open_channel_rejects_stale_result():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    conn_id = manager._conn_id
    manager._conn_id = conn_id + 1  # 模拟连接已被替换
    from ssh_socks5d.manager import StaleChannel

    with pytest.raises(StaleChannel):
        await manager.open_channel(factory.conns[0], conn_id, "h", 1, 0.3)
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task


@pytest.mark.asyncio
async def test_open_channel_timeout_maps_to_reply():
    factory = ConnFactory(["ok"])
    manager = make_manager(factory)
    run_task = asyncio.create_task(manager.run())
    await wait_until(lambda: manager.state == "NORMAL")
    factory.conns[0].mode = "hang"
    from ssh_socks5d.manager import AcquireError

    with pytest.raises(AcquireError) as exc:
        await manager.open_channel(
            factory.conns[0], manager._conn_id, "h", 1, 0.05
        )
    assert exc.value.reply == 0x06
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task

@pytest.mark.asyncio
async def test_probe_success_logged_only_first_three():
    import logging as logging_mod

    manager = make_manager(ConnFactory(["ok"]))  # 不启动 run，避免后台探测竞态
    manager._state = "NORMAL"
    manager._conn_id = manager._conn_seq = 1
    manager._last_success = manager._clock()
    records = []
    handler = logging_mod.Handler()
    handler.emit = lambda record: records.append(record)
    probe_logger = logging_mod.getLogger("ssh_socks5d.manager")
    probe_logger.addHandler(handler)
    probe_logger.setLevel(logging_mod.DEBUG)
    try:
        for _ in range(5):
            manager._on_probe_result(1, 0, True, "", manager._clock(), 0.05)
            await asyncio.sleep(0)
        cycle = [r for r in records
                 if "验证" not in r.getMessage()
                 and r.getMessage().startswith("探测")]
        infos = [r for r in cycle if r.levelno == logging_mod.INFO]
        debugs = [r for r in cycle if r.levelno == logging_mod.DEBUG]
        assert len(infos) == 3
        assert len(debugs) == 2
        # 新连接建立后重新详录
        manager._adopt(object())
        assert manager._probe_success_logged == 0
    finally:
        probe_logger.removeHandler(handler)
        probe_logger.setLevel(logging_mod.NOTSET)
