"""基于加密 WebSocket 二进制帧的多路复用与子流级窗口流控."""

from __future__ import annotations

import asyncio
from collections import deque
import logging
import os
import struct
from typing import Awaitable, Callable

from . import obfs_proto, relay, socks5

logger = logging.getLogger("ssh_socks5d.mux")

INITIAL_WINDOW = 262144  # 256 KiB
MAX_DATA_CHUNK = 32768   # 32 KiB
DEFAULT_PING_INTERVAL = 20.0
DEFAULT_MAX_STREAMS = 256
SEND_QUEUE_LIMIT = 256


class MuxError(Exception):
    """多路复用会话或子流错误."""


class MuxOpenError(MuxError):
    """远端建连或探测失败, 携带对应 SOCKS5 错误码."""

    def __init__(self, reply: int, reason: str) -> None:
        super().__init__(reason)
        self.reply = reply


OpenHandler = Callable[
    [str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]
]
ProbeHandler = Callable[[str, int], Awaitable[None]]


class MuxStreamReader:
    """兼容 asyncio.StreamReader.read() 的多路复用子流读取端."""

    def __init__(self, session: MuxSession, stream_id: int, initial_window: int) -> None:
        self._session = session
        self._stream_id = stream_id
        self._initial_window = initial_window
        self._update_threshold = max(1, initial_window // 2)
        self._recv_credit = initial_window
        self._consumed_since_ack = 0
        self._buf = bytearray()
        self._eof = False
        self._error: Exception | None = None
        self._closed = False
        self._event = asyncio.Event()

    def feed_data(self, data: bytes) -> None:
        if self._closed or self._eof:
            return
        if len(data) > self._recv_credit:
            raise MuxError(f"stream {self._stream_id} flow control overflow")
        self._recv_credit -= len(data)
        self._buf.extend(data)
        self._event.set()

    def feed_eof(self) -> None:
        self._eof = True
        self._event.set()

    def feed_error(self, exc: Exception) -> None:
        if self._error is None:
            self._error = exc
        self._eof = True
        self._event.set()

    def mark_closed(self) -> None:
        self._closed = True
        self._event.set()

    async def read(self, n: int = -1) -> bytes:
        while not self._buf:
            if self._error is not None:
                raise self._error
            if self._eof or self._closed:
                return b""
            self._event.clear()
            if self._buf or self._eof or self._closed or self._error is not None:
                continue
            await self._event.wait()

        if n is None or n < 0 or n >= len(self._buf):
            chunk = bytes(self._buf)
            self._buf.clear()
        else:
            chunk = bytes(self._buf[:n])
            del self._buf[:n]

        if chunk and not self._eof and not self._closed:
            self._consumed_since_ack += len(chunk)
            if self._consumed_since_ack >= self._update_threshold:
                inc = self._consumed_since_ack
                self._consumed_since_ack = 0
                self._recv_credit += inc
                self._session._send_control(
                    self._stream_id,
                    obfs_proto.MSG_WINDOW_UPDATE,
                    struct.pack("!I", inc),
                )
        return chunk


class MuxStreamWriter:
    """兼容 asyncio.StreamWriter 接口的多路复用子流写入端."""

    def __init__(self, session: MuxSession, stream_id: int, initial_window: int) -> None:
        self._session = session
        self._stream_id = stream_id
        self._send_window = initial_window
        self._buf = bytearray()
        self._window_event = asyncio.Event()
        self._drain_lock = asyncio.Lock()
        self._eof_sent = False
        self._closed = False
        self._error: Exception | None = None

    def is_closing(self) -> bool:
        return self._closed or self._session.is_closed

    def add_window(self, increment: int) -> None:
        if increment <= 0:
            return
        self._send_window += increment
        self._window_event.set()

    def abort_with(self, exc: Exception) -> None:
        if self._error is None:
            self._error = exc
        self._closed = True
        self._window_event.set()

    def write(self, data: bytes) -> None:
        if self._closed or self._eof_sent or self._session.is_closed:
            return
        if data:
            self._buf.extend(data)

    async def drain(self) -> None:
        async with self._drain_lock:
            while self._buf:
                if self._error is not None:
                    raise self._error
                if self._closed or self._session.is_closed:
                    raise ConnectionResetError("stream closed")
                if self._send_window <= 0:
                    self._window_event.clear()
                    if (
                        self._send_window <= 0
                        and not self._closed
                        and not self._session.is_closed
                        and self._error is None
                    ):
                        await self._window_event.wait()
                    continue
                n = min(len(self._buf), MAX_DATA_CHUNK, self._send_window)
                chunk = bytes(self._buf[:n])
                del self._buf[:n]
                self._send_window -= n
                await self._session._send_data(self._stream_id, chunk)

    def write_eof(self) -> None:
        if self._eof_sent or self._closed or self._session.is_closed:
            return
        self._eof_sent = True
        if not self._buf:
            self._session._send_ordered(self._stream_id, obfs_proto.MSG_EOF, b"")
            self._session._on_local_eof(self._stream_id)
            return
        # 若调用方未先 await drain(), 异步冲刷残留字节后再发 EOF
        asyncio.ensure_future(self._flush_then_eof())

    async def _flush_then_eof(self) -> None:
        try:
            await self.drain()
        except Exception:  # noqa: BLE001
            return
        self._session._send_ordered(self._stream_id, obfs_proto.MSG_EOF, b"")
        self._session._on_local_eof(self._stream_id)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._buf.clear()
        self._window_event.set()
        self._session._on_local_close(self._stream_id, eof_sent=self._eof_sent)

    async def wait_closed(self) -> None:
        return None


class _StreamEntry:
    __slots__ = (
        "stream_id",
        "reader",
        "writer",
        "local_eof",
        "remote_eof",
        "relay_task",
    )

    def __init__(self, stream_id: int, reader: MuxStreamReader, writer: MuxStreamWriter) -> None:
        self.stream_id = stream_id
        self.reader = reader
        self.writer = writer
        self.local_eof = False
        self.remote_eof = False
        self.relay_task: asyncio.Task | None = None


class MuxSession:
    """单条混淆 WebSocket 连接上的多路复用会话引擎."""

    def __init__(
        self,
        transport: obfs_proto.WebSocketTransport,
        send_cipher: obfs_proto.AEADCipher,
        recv_cipher: obfs_proto.AEADCipher,
        *,
        is_client: bool,
        open_handler: OpenHandler | None = None,
        probe_handler: ProbeHandler | None = None,
        ping_interval: float = DEFAULT_PING_INTERVAL,
        initial_window: int = INITIAL_WINDOW,
        max_streams: int = DEFAULT_MAX_STREAMS,
    ) -> None:
        self._transport = transport
        self._send_cipher = send_cipher
        self._recv_cipher = recv_cipher
        self._is_client = is_client
        self._open_handler = open_handler
        self._probe_handler = probe_handler
        self._ping_interval = ping_interval
        self._initial_window = initial_window
        self._max_streams = max_streams

        self._next_stream_id = 1
        self._next_probe_id = 1
        self._streams: dict[int, _StreamEntry] = {}
        self._pending_opens: dict[int, asyncio.Future] = {}
        self._pending_probes: dict[int, asyncio.Future] = {}
        self._server_tasks: set[asyncio.Task] = set()

        self._tx_queue: deque[tuple[int, int, bytes]] = deque()
        self._urgent_queue: deque[tuple[int, int, bytes]] = deque()
        self._tx_wakeup = asyncio.Event()
        self._tx_space = asyncio.Event()
        self._tx_space.set()

        self._closed = False
        self._closed_event = asyncio.Event()
        self._tasks: list[asyncio.Task] = []
        self._started = False

    @property
    def is_closed(self) -> bool:
        return self._closed

    def start(self) -> None:
        if self._started or self._closed:
            return
        self._started = True
        self._tasks.append(asyncio.ensure_future(self._reader_loop()))
        self._tasks.append(asyncio.ensure_future(self._writer_loop()))
        if self._is_client and self._ping_interval > 0:
            self._tasks.append(asyncio.ensure_future(self._ping_loop()))

    def _send_control(self, stream_id: int, msg_type: int, payload: bytes) -> None:
        if self._closed:
            return
        self._urgent_queue.append((stream_id, msg_type, payload))
        self._tx_wakeup.set()

    def _send_ordered(self, stream_id: int, msg_type: int, payload: bytes) -> None:
        if self._closed:
            return
        self._tx_queue.append((stream_id, msg_type, payload))
        if len(self._tx_queue) >= SEND_QUEUE_LIMIT:
            self._tx_space.clear()
        self._tx_wakeup.set()

    async def _send_data(self, stream_id: int, chunk: bytes) -> None:
        while len(self._tx_queue) >= SEND_QUEUE_LIMIT:
            if self._closed:
                raise ConnectionResetError("mux session closed")
            await self._tx_space.wait()
        if self._closed:
            raise ConnectionResetError("mux session closed")
        self._tx_queue.append((stream_id, obfs_proto.MSG_DATA, chunk))
        if len(self._tx_queue) >= SEND_QUEUE_LIMIT:
            self._tx_space.clear()
        self._tx_wakeup.set()

    def _on_local_eof(self, stream_id: int) -> None:
        entry = self._streams.get(stream_id)
        if entry is None:
            return
        entry.local_eof = True
        if entry.remote_eof:
            self._drop_stream(stream_id)

    def _on_local_close(self, stream_id: int, *, eof_sent: bool) -> None:
        entry = self._streams.get(stream_id)
        if entry is None:
            return
        entry.reader.mark_closed()
        if not (eof_sent and entry.remote_eof):
            self._send_control(stream_id, obfs_proto.MSG_RST, b"")
        self._drop_stream(stream_id)

    def _drop_stream(self, stream_id: int) -> None:
        entry = self._streams.pop(stream_id, None)
        if entry is not None and entry.relay_task is not None:
            if not entry.relay_task.done() and entry.relay_task is not asyncio.current_task():
                entry.relay_task.cancel()

    async def open_connection(
        self, host: str, port: int, encoding=None
    ) -> tuple[MuxStreamReader, MuxStreamWriter]:
        """打开一条远端出站子流 (接口兼容 asyncssh.open_connection)."""
        _ = encoding
        if not self._is_client:
            raise MuxError("open_connection is client-only")
        if self._closed:
            raise ConnectionResetError("mux session closed")
        if len(self._streams) + len(self._pending_opens) >= self._max_streams:
            raise MuxOpenError(socks5.REP_GENERAL_FAILURE, "too many streams")

        stream_id = self._next_stream_id
        self._next_stream_id += 1
        target_bytes = obfs_proto.encode_target(host, port)
        fut = asyncio.get_running_loop().create_future()
        self._pending_opens[stream_id] = fut
        self._send_control(stream_id, obfs_proto.MSG_OPEN, target_bytes)
        try:
            return await fut
        except BaseException:
            self._pending_opens.pop(stream_id, None)
            if stream_id in self._streams:
                self._streams[stream_id].writer.close()
            raise

    async def probe(self, host: str, port: int) -> None:
        """请求服务端向目标发起一次性 TCP 建连探测."""
        if not self._is_client:
            raise MuxError("probe is client-only")
        if self._closed:
            raise ConnectionResetError("mux session closed")
        probe_id = self._next_probe_id
        self._next_probe_id += 1
        payload = struct.pack("!I", probe_id) + obfs_proto.encode_target(host, port)
        fut = asyncio.get_running_loop().create_future()
        self._pending_probes[probe_id] = fut
        self._send_control(0, obfs_proto.MSG_PROBE, payload)
        try:
            await fut
        except BaseException:
            self._pending_probes.pop(probe_id, None)
            raise

    async def _writer_loop(self) -> None:
        try:
            while not self._closed:
                while self._urgent_queue or self._tx_queue:
                    if self._urgent_queue:
                        sid, mtype, payload = self._urgent_queue.popleft()
                    else:
                        sid, mtype, payload = self._tx_queue.popleft()
                        if len(self._tx_queue) < SEND_QUEUE_LIMIT:
                            self._tx_space.set()
                    inner = obfs_proto.encode_inner_frame(sid, mtype, payload)
                    sealed = self._send_cipher.seal(inner)
                    await self._transport.send_binary(sealed)
                self._tx_wakeup.clear()
                if self._urgent_queue or self._tx_queue or self._closed:
                    continue
                await self._tx_wakeup.wait()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug("mux writer loop ended: %s", type(exc).__name__)
            self.abort()

    async def _reader_loop(self) -> None:
        try:
            while not self._closed:
                raw = await self._transport.recv_binary()
                plaintext = self._recv_cipher.open(raw)
                sid, mtype, _flags, payload = obfs_proto.decode_inner_frame(plaintext)
                self._dispatch_frame(sid, mtype, payload)
        except asyncio.CancelledError:
            raise
        except obfs_proto.WebSocketClosed:
            self.abort()
        except Exception as exc:  # noqa: BLE001
            logger.debug("mux reader loop ended: %s", type(exc).__name__)
            self.abort()

    async def _ping_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(self._ping_interval)
                if self._closed:
                    break
                await self._transport.send_ping(b"hb")
                await self._transport.wait_pong(timeout=max(5.0, self._ping_interval))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug("mux ping loop ended: %s", type(exc).__name__)
            self.abort()

    def _dispatch_frame(self, stream_id: int, msg_type: int, payload: bytes) -> None:
        if msg_type == obfs_proto.MSG_OPEN:
            self._handle_open_frame(stream_id, payload)
        elif msg_type == obfs_proto.MSG_OPEN_OK:
            self._handle_open_ok(stream_id)
        elif msg_type == obfs_proto.MSG_OPEN_ERR:
            rep = payload[0] if payload else socks5.REP_GENERAL_FAILURE
            self._handle_open_err(stream_id, rep)
        elif msg_type == obfs_proto.MSG_DATA:
            self._handle_data(stream_id, payload)
        elif msg_type == obfs_proto.MSG_EOF:
            self._handle_eof(stream_id)
        elif msg_type == obfs_proto.MSG_RST:
            self._handle_rst(stream_id)
        elif msg_type == obfs_proto.MSG_WINDOW_UPDATE:
            if len(payload) != 4:
                raise MuxError("invalid WINDOW_UPDATE payload")
            (inc,) = struct.unpack("!I", payload)
            entry = self._streams.get(stream_id)
            if entry is not None:
                entry.writer.add_window(inc)
        elif msg_type == obfs_proto.MSG_PROBE:
            self._handle_probe_frame(payload)
        elif msg_type == obfs_proto.MSG_PROBE_RES:
            self._handle_probe_res(payload)
        else:
            raise MuxError(f"unknown mux msg_type: {msg_type}")

    def _create_stream_entry(self, stream_id: int) -> _StreamEntry:
        reader = MuxStreamReader(self, stream_id, self._initial_window)
        writer = MuxStreamWriter(self, stream_id, self._initial_window)
        entry = _StreamEntry(stream_id, reader, writer)
        self._streams[stream_id] = entry
        return entry

    def _handle_open_ok(self, stream_id: int) -> None:
        fut = self._pending_opens.pop(stream_id, None)
        if fut is None or fut.done():
            self._send_control(stream_id, obfs_proto.MSG_RST, b"")
            return
        entry = self._create_stream_entry(stream_id)
        fut.set_result((entry.reader, entry.writer))

    def _handle_open_err(self, stream_id: int, rep: int) -> None:
        fut = self._pending_opens.pop(stream_id, None)
        if fut is not None and not fut.done():
            fut.set_exception(MuxOpenError(rep, f"remote open failed ({rep})"))

    def _handle_data(self, stream_id: int, payload: bytes) -> None:
        entry = self._streams.get(stream_id)
        if entry is None:
            return
        try:
            entry.reader.feed_data(payload)
        except MuxError:
            entry.reader.feed_error(ConnectionResetError("window overflow"))
            entry.writer.abort_with(ConnectionResetError("window overflow"))
            self._send_control(stream_id, obfs_proto.MSG_RST, b"")
            self._drop_stream(stream_id)

    def _handle_eof(self, stream_id: int) -> None:
        entry = self._streams.get(stream_id)
        if entry is None:
            return
        entry.remote_eof = True
        entry.reader.feed_eof()
        if entry.local_eof:
            self._drop_stream(stream_id)

    def _handle_rst(self, stream_id: int) -> None:
        fut = self._pending_opens.pop(stream_id, None)
        if fut is not None and not fut.done():
            fut.set_exception(MuxOpenError(socks5.REP_GENERAL_FAILURE, "stream reset"))
            return
        entry = self._streams.get(stream_id)
        if entry is None:
            return
        entry.reader.feed_error(ConnectionResetError("remote reset stream"))
        entry.writer.abort_with(ConnectionResetError("remote reset stream"))
        self._drop_stream(stream_id)

    def _handle_open_frame(self, stream_id: int, payload: bytes) -> None:
        if self._is_client or self._open_handler is None or stream_id == 0:
            raise MuxError("unexpected OPEN frame")
        if stream_id in self._streams:
            raise MuxError(f"duplicate stream_id: {stream_id}")
        if len(self._streams) >= self._max_streams:
            self._send_control(
                stream_id, obfs_proto.MSG_OPEN_ERR, bytes([socks5.REP_GENERAL_FAILURE])
            )
            return
        try:
            host, port = obfs_proto.decode_target(payload)
        except obfs_proto.ObfsProtoError:
            self._send_control(
                stream_id,
                obfs_proto.MSG_OPEN_ERR,
                bytes([socks5.REP_ADDRESS_TYPE_NOT_SUPPORTED]),
            )
            return
        task = asyncio.ensure_future(self._server_open_and_relay(stream_id, host, port))
        self._server_tasks.add(task)
        task.add_done_callback(self._server_tasks.discard)

    async def _server_open_and_relay(
        self, stream_id: int, host: str, port: int
    ) -> None:
        assert self._open_handler is not None
        try:
            target_r, target_w = await self._open_handler(host, port)
        except MuxOpenError as exc:
            self._send_control(stream_id, obfs_proto.MSG_OPEN_ERR, bytes([exc.reply]))
            return
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            self._send_control(
                stream_id, obfs_proto.MSG_OPEN_ERR, bytes([socks5.REP_GENERAL_FAILURE])
            )
            return

        if self._closed:
            relay.close_writer(target_w)
            return

        entry = self._create_stream_entry(stream_id)
        entry.relay_task = asyncio.current_task()
        self._send_ordered(stream_id, obfs_proto.MSG_OPEN_OK, b"")
        try:
            await relay.relay(target_r, target_w, entry.reader, entry.writer)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass
        finally:
            self._drop_stream(stream_id)

    def _handle_probe_frame(self, payload: bytes) -> None:
        if self._is_client or self._probe_handler is None or len(payload) < 8:
            raise MuxError("invalid PROBE frame")
        (probe_id,) = struct.unpack("!I", payload[:4])
        try:
            host, port = obfs_proto.decode_target(payload[4:])
        except obfs_proto.ObfsProtoError:
            self._send_control(
                0,
                obfs_proto.MSG_PROBE_RES,
                struct.pack("!IBB", probe_id, 0, socks5.REP_ADDRESS_TYPE_NOT_SUPPORTED),
            )
            return
        task = asyncio.ensure_future(self._server_run_probe(probe_id, host, port))
        self._server_tasks.add(task)
        task.add_done_callback(self._server_tasks.discard)

    async def _server_run_probe(self, probe_id: int, host: str, port: int) -> None:
        assert self._probe_handler is not None
        ok = 1
        err_rep = 0
        try:
            await self._probe_handler(host, port)
        except MuxOpenError as exc:
            ok = 0
            err_rep = exc.reply
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            ok = 0
            err_rep = socks5.REP_GENERAL_FAILURE
        self._send_control(
            0, obfs_proto.MSG_PROBE_RES, struct.pack("!IBB", probe_id, ok, err_rep)
        )

    def _handle_probe_res(self, payload: bytes) -> None:
        if len(payload) != 6:
            raise MuxError("invalid PROBE_RES frame")
        probe_id, ok, err_rep = struct.unpack("!IBB", payload)
        fut = self._pending_probes.pop(probe_id, None)
        if fut is None or fut.done():
            return
        if ok:
            fut.set_result(None)
        else:
            fut.set_exception(MuxOpenError(err_rep, f"remote probe failed ({err_rep})"))

    def _fail_all(self) -> None:
        # 每个消费点独立异常实例: 共享同一对象会让多方 raise 在其上叠加
        # 交叉的 traceback, 且未被取回的任务会触发 never retrieved 告警。
        for fut in list(self._pending_opens.values()):
            if not fut.done():
                fut.set_exception(ConnectionResetError("mux session closed"))
        self._pending_opens.clear()
        for fut in list(self._pending_probes.values()):
            if not fut.done():
                fut.set_exception(ConnectionResetError("mux session closed"))
        self._pending_probes.clear()
        for entry in list(self._streams.values()):
            entry.reader.feed_error(ConnectionResetError("mux session closed"))
            entry.writer.abort_with(ConnectionResetError("mux session closed"))
            if entry.relay_task is not None and not entry.relay_task.done():
                entry.relay_task.cancel()
        self._streams.clear()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._tx_space.set()
        self._tx_wakeup.set()
        self._fail_all()
        for task in list(self._server_tasks):
            task.cancel()
        for task in self._tasks:
            task.cancel()
        asyncio.ensure_future(self._graceful_transport_close())

    async def _graceful_transport_close(self) -> None:
        try:
            await self._transport.send_close(1000)
        finally:
            self._transport.close()
            self._closed_event.set()

    def abort(self) -> None:
        if self._closed:
            self._transport.close()
            self._closed_event.set()
            return
        self._closed = True
        self._tx_space.set()
        self._tx_wakeup.set()
        self._fail_all()
        for task in list(self._server_tasks):
            task.cancel()
        for task in self._tasks:
            task.cancel()
        self._transport.close()
        self._closed_event.set()

    async def wait_closed(self) -> None:
        await self._closed_event.wait()
        await self._transport.wait_closed()


async def server_handshake_mux(
    transport: obfs_proto.WebSocketTransport,
    psk: bytes,
    client_nonce: bytes,
    *,
    open_handler: OpenHandler,
    probe_handler: ProbeHandler,
    initial_window: int = INITIAL_WINDOW,
    max_streams: int = DEFAULT_MAX_STREAMS,
) -> MuxSession:
    """服务端发送 SERVER_HELLO 并构建已就绪的 MuxSession."""
    server_nonce = os.urandom(obfs_proto.NONCE_LEN)
    init_key = obfs_proto.derive_init_key(psk, client_nonce)
    init_cipher = obfs_proto.AEADCipher(init_key, obfs_proto.DIR_S2C_INIT)
    hello = obfs_proto.encode_inner_frame(
        0, obfs_proto.MSG_SERVER_HELLO, server_nonce + client_nonce
    )
    await transport.send_binary(init_cipher.seal(hello))

    c2s_key, s2c_key = obfs_proto.derive_session_keys(psk, client_nonce, server_nonce)
    send_cipher = obfs_proto.AEADCipher(s2c_key, obfs_proto.DIR_S2C)
    recv_cipher = obfs_proto.AEADCipher(c2s_key, obfs_proto.DIR_C2S)
    return MuxSession(
        transport,
        send_cipher,
        recv_cipher,
        is_client=False,
        open_handler=open_handler,
        probe_handler=probe_handler,
        ping_interval=0.0,
        initial_window=initial_window,
        max_streams=max_streams,
    )


async def client_handshake_mux(
    transport: obfs_proto.WebSocketTransport,
    psk: bytes,
    client_nonce: bytes,
    *,
    ping_interval: float = DEFAULT_PING_INTERVAL,
    initial_window: int = INITIAL_WINDOW,
    max_streams: int = DEFAULT_MAX_STREAMS,
    handshake_timeout: float = obfs_proto.HTTP_HANDSHAKE_TIMEOUT,
) -> MuxSession:
    """客户端接收并验证 SERVER_HELLO, 构建已就绪的 MuxSession."""
    raw = await asyncio.wait_for(
        transport.recv_binary(), timeout=handshake_timeout
    )
    init_key = obfs_proto.derive_init_key(psk, client_nonce)
    init_cipher = obfs_proto.AEADCipher(init_key, obfs_proto.DIR_S2C_INIT)
    sid, mtype, _flags, payload = obfs_proto.decode_inner_frame(init_cipher.open(raw))
    if (
        sid != 0
        or mtype != obfs_proto.MSG_SERVER_HELLO
        or len(payload) != obfs_proto.NONCE_LEN * 2
        or payload[obfs_proto.NONCE_LEN :] != client_nonce
    ):
        raise obfs_proto.ObfsProtoError("invalid SERVER_HELLO")
    server_nonce = payload[: obfs_proto.NONCE_LEN]

    c2s_key, s2c_key = obfs_proto.derive_session_keys(psk, client_nonce, server_nonce)
    send_cipher = obfs_proto.AEADCipher(c2s_key, obfs_proto.DIR_C2S)
    recv_cipher = obfs_proto.AEADCipher(s2c_key, obfs_proto.DIR_S2C)
    return MuxSession(
        transport,
        send_cipher,
        recv_cipher,
        is_client=True,
        ping_interval=ping_interval,
        initial_window=initial_window,
        max_streams=max_streams,
    )


async def connect_obfs_session(cfg: obfs_proto.ObfsClientConfig) -> MuxSession:
    """发起 HTTP/1.1 WebSocket 升级握手并建立客户端 MuxSession."""
    reader, writer = await asyncio.open_connection(
        cfg.connect_host,
        cfg.connect_port,
        ssl=cfg.use_tls,
        server_hostname=(cfg.host_header if cfg.use_tls else None),
    )
    try:
        token, client_nonce = obfs_proto.make_auth_token(cfg.psk, cfg.ws_path)
        req_bytes, expected_accept = obfs_proto.build_ws_upgrade_request(
            cfg.host_header,
            cfg.ws_path,
            cfg.cookie_name,
            token,
            user_agent=cfg.user_agent,
        )
        writer.write(req_bytes)
        await writer.drain()

        status, _reason, headers = await obfs_proto.read_http_response_head(reader)
        if status != 101:
            raise obfs_proto.ObfsProtoError(
                f"HTTP upgrade rejected (status={status})"
            )
        if headers.get("sec-websocket-accept", "").strip() != expected_accept:
            raise obfs_proto.ObfsProtoError("invalid Sec-WebSocket-Accept")

        transport = obfs_proto.WebSocketTransport(reader, writer, is_client=True)
        session = await client_handshake_mux(
            transport,
            cfg.psk,
            client_nonce,
            ping_interval=cfg.ping_interval,
            handshake_timeout=cfg.handshake_timeout,
        )
        session.start()
        return session
    except BaseException:
        relay.close_writer(writer)
        raise
