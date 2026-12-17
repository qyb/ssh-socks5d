"""mux 多路复用与流控单元测试。"""

from __future__ import annotations

import asyncio
import logging
import socket

import pytest

from ssh_socks5d import mux, obfs_proto
from ssh_socks5d import relay as relay_mod


async def _make_ws_pair():
    sock_c, sock_s = socket.socketpair()
    cr, cw = await asyncio.open_connection(sock=sock_c)
    sr, sw = await asyncio.open_connection(sock=sock_s)
    ws_c = obfs_proto.WebSocketTransport(cr, cw, is_client=True)
    ws_s = obfs_proto.WebSocketTransport(sr, sw, is_client=False)
    return ws_c, ws_s


async def _start_target_server():
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            mode = await reader.readexactly(1)
            if mode == b"B":
                # burst 模式: 立即下发 2048 字节后半关闭
                writer.write(b"B" * 2048)
                await writer.drain()
                try:
                    writer.write_eof()
                except Exception:
                    pass
                return
            # echo 模式
            writer.write(mode)
            await writer.drain()
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
            try:
                writer.write_eof()
            except Exception:
                pass
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    return srv, port


async def _make_mux_pair(initial_window: int = mux.INITIAL_WINDOW):
    target_srv, target_port = await _start_target_server()
    ws_c, ws_s = await _make_ws_pair()
    psk = bytes(range(32))
    client_nonce = b"\x11" * 16

    async def open_handler(host: str, port: int):
        if host == "refuse.test":
            raise mux.MuxOpenError(0x05, "refused")
        return await asyncio.open_connection("127.0.0.1", target_port)

    async def probe_handler(host: str, port: int):
        if host == "badprobe.test":
            raise mux.MuxOpenError(0x05, "probe failed")
        r, w = await asyncio.open_connection("127.0.0.1", target_port)
        w.close()

    s_task = asyncio.create_task(
        mux.server_handshake_mux(
            ws_s,
            psk,
            client_nonce,
            open_handler=open_handler,
            probe_handler=probe_handler,
            initial_window=initial_window,
        )
    )
    c_task = asyncio.create_task(
        mux.client_handshake_mux(
            ws_c,
            psk,
            client_nonce,
            ping_interval=0.0,
            initial_window=initial_window,
        )
    )
    srv_mux, cli_mux = await asyncio.gather(s_task, c_task)
    srv_mux.start()
    cli_mux.start()
    return cli_mux, srv_mux, target_srv, target_port


@pytest.mark.asyncio
async def test_mux_concurrent_streams_and_half_close():
    cli_mux, srv_mux, target_srv, _ = await _make_mux_pair()
    try:
        async def roundtrip(idx: int):
            r, w = await cli_mux.open_connection(f"s{idx}.example", 80, encoding=None)
            payload = f"E-hello-{idx}-".encode() * 100
            w.write(payload)
            await w.drain()
            w.write_eof()

            got = bytearray()
            while True:
                chunk = await r.read(1024)
                if not chunk:
                    break
                got.extend(chunk)
            assert bytes(got) == payload
            w.close()

        await asyncio.gather(*(roundtrip(i) for i in range(5)))

        with pytest.raises(mux.MuxOpenError) as exc_info:
            await cli_mux.open_connection("refuse.test", 443)
        assert exc_info.value.reply == 0x05
    finally:
        cli_mux.close()
        srv_mux.close()
        await asyncio.gather(cli_mux.wait_closed(), srv_mux.wait_closed())
        target_srv.close()
        await target_srv.wait_closed()


@pytest.mark.asyncio
async def test_mux_per_stream_backpressure_does_not_block_other_streams():
    cli_mux, srv_mux, target_srv, _ = await _make_mux_pair(initial_window=1024)
    try:
        # stream 1 触发服务端突发下发 2048 字节，客户端暂不消费 r1
        r1, w1 = await cli_mux.open_connection("burst.example", 80)
        w1.write(b"B")
        await w1.drain()
        await asyncio.sleep(0.05)

        # 此时 stream 1 窗口应已耗尽，但 stream 2 仍能独立完成收发
        r2, w2 = await cli_mux.open_connection("fast.example", 80)
        w2.write(b"Efast-ping")
        await w2.drain()
        w2.write_eof()
        got2 = bytearray()
        while True:
            chunk = await asyncio.wait_for(r2.read(1024), timeout=2.0)
            if not chunk:
                break
            got2.extend(chunk)
        assert bytes(got2) == b"Efast-ping"
        w2.close()

        # 消费 r1 触发 WINDOW_UPDATE，其余 1024 字节应顺利到达并结束
        got1 = bytearray()
        while True:
            chunk = await asyncio.wait_for(r1.read(512), timeout=2.0)
            if not chunk:
                break
            got1.extend(chunk)
        assert bytes(got1) == b"B" * 2048
        w1.close()
    finally:
        cli_mux.close()
        srv_mux.close()
        await asyncio.gather(cli_mux.wait_closed(), srv_mux.wait_closed())
        target_srv.close()
        await target_srv.wait_closed()


@pytest.mark.asyncio
async def test_mux_probe_and_disconnect_notification():
    cli_mux, srv_mux, target_srv, _ = await _make_mux_pair()
    try:
        await cli_mux.probe("okprobe.test", 443)
        with pytest.raises(mux.MuxOpenError):
            await cli_mux.probe("badprobe.test", 443)

        srv_mux.abort()
        await asyncio.wait_for(cli_mux.wait_closed(), timeout=2.0)
    finally:
        cli_mux.close()
        srv_mux.close()
        target_srv.close()
        await target_srv.wait_closed()


@pytest.mark.asyncio
async def test_client_handshake_timeout_when_server_silent():
    ws_c, ws_s = await _make_ws_pair()
    try:
        # 服务端不发 SERVER_HELLO, 客户端必须在 handshake_timeout 内放弃
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(
                mux.client_handshake_mux(
                    ws_c,
                    bytes(range(32)),
                    b"\x11" * 16,
                    handshake_timeout=0.2,
                ),
                timeout=2.0,
            )
    finally:
        ws_c.close()
        ws_s.close()
        await asyncio.gather(ws_c.wait_closed(), ws_s.wait_closed())


def _pump_tasks() -> list[asyncio.Task]:
    return [
        t
        for t in asyncio.all_tasks()
        if getattr(t.get_coro(), "__name__", "") == "_pump"
    ]


def _assert_no_unretrieved(pump_tasks: list[asyncio.Task]) -> None:
    # 注意: 必须先读 _log_traceback 再调 task.exception(), 后者本身就会取回异常并清掉标志。
    for t in pump_tasks:
        if t.done() and not t.cancelled():
            leaked = getattr(t, "_log_traceback", False)
            exc = t.exception()
            assert not (leaked and exc is not None), (
                f"{t.get_coro()} 的异常未被取回, 将触发 never retrieved 告警"
            )


@pytest.mark.asyncio
async def test_relay_on_mux_abort_raises_and_retrieves_all_exceptions(caplog):
    """会话中止时在途 relay 必须上抛异常, 且两个方向的异常都被取回."""
    caplog.set_level(logging.ERROR, logger="asyncio")
    # 小窗口使发送方向挂起在 drain() 上, abort 时两方向均可带异常结束
    cli_mux, srv_mux, target_srv, _ = await _make_mux_pair(initial_window=1024)
    sock_a, sock_b = socket.socketpair()
    local_r, local_w = await asyncio.open_connection(sock=sock_a)
    try:
        r, w = await cli_mux.open_connection("echo.example", 80)
        relay_task = asyncio.ensure_future(
            relay_mod.relay(local_r, local_w, r, w)
        )
        # 超过 1024 窗口, 使 relay 发送方向阻塞在 writer.drain() 的窗口等待
        local_w.write(b"X" * 4096)
        await local_w.drain()
        await asyncio.sleep(0.05)
        pumps = _pump_tasks()

        # 服务端踢掉会话 -> 客户端 mux 断开 -> relay 两个方向同时带异常结束
        srv_mux.abort()
        await asyncio.sleep(0.1)
        with pytest.raises(ConnectionResetError):
            await asyncio.wait_for(relay_task, timeout=2.0)

        _assert_no_unretrieved(pumps)
        assert not any(
            "Task exception was never retrieved" in rec.getMessage()
            for rec in caplog.records
        )
    finally:
        cli_mux.close()
        srv_mux.close()
        await asyncio.gather(cli_mux.wait_closed(), srv_mux.wait_closed())
        target_srv.close()
        await target_srv.wait_closed()
        local_w.close()
        sock_b.close()


class _FakeWriter:
    """满足 _pump 所需接口的最小 writer, drain/write 直接返回."""

    def write(self, data):
        pass

    async def drain(self):
        pass

    def write_eof(self):
        pass

    def close(self):
        pass


@pytest.mark.asyncio
async def test_relay_cancel_before_wait_wakes_retrieves_child_exceptions():
    """复现线上重建窗口: wait 醒来之前 relay 被取消.

    在同一事件循环轮内先给两个方向注入异常(子任务恢复入队), 再取消 relay:
    子任务随后恢复并带异常完成, 但 asyncio.wait 的回调因 waiter 已取消而
    短路, 异常只能由 relay 的 finally 兜底取回 —— 否则 GC 时打出
    "Task exception was never retrieved".
    """
    src_a = asyncio.StreamReader()
    src_b = asyncio.StreamReader()
    relay_task = asyncio.ensure_future(
        relay_mod.relay(src_a, _FakeWriter(), src_b, _FakeWriter())
    )
    await asyncio.sleep(0.02)  # relay 挂到 asyncio.wait, 两个 _pump 创建并挂起
    pumps = _pump_tasks()
    assert len(pumps) == 2

    err = ConnectionResetError("mux session closed")
    src_a.set_exception(err)
    src_b.set_exception(err)
    relay_task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(relay_task, timeout=2.0)
    await asyncio.sleep(0.05)

    _assert_no_unretrieved(pumps)
