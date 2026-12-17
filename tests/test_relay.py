"""relay 双向转发的单元测试：数据往返、EOF 传递与异常清理。

拓扑：客户端端点 ──socket#1── relay ──socket#2── 远端端点，
两侧各用一对 socket，relay 桥接其中的两段。

注意：本地 socket 的 asyncio transport 收到 EOF 且无待发数据时会
自动关闭，“半关闭后反向数据传完”的完整语义由 e2e 中 asyncssh
通道（保留半关闭）覆盖；此处验证 relay 自身的转发、EOF 传递与
清理行为。
"""

import asyncio
import socket

import pytest

from ssh_socks5d import relay


async def _open_pair():
    """一对直连的 (reader, writer)。"""
    sock_a, sock_b = socket.socketpair()
    reader_a, writer_a = await asyncio.open_connection(sock=sock_a)
    reader_b, writer_b = await asyncio.open_connection(sock=sock_b)
    return reader_a, writer_a, reader_b, writer_b


@pytest.mark.asyncio
async def make_relay_links():
    """返回 (客户端 writer, 客户端 reader, 远端 writer, 远端 reader,
    relay 任务, relay 的 socks 侧 reader) 并启动 relay。"""
    ra, wa, cr, cw = await _open_pair()   # socket#1: relay 的 socks 侧 ←→ 客户端
    rb, wb, fr, fw = await _open_pair()   # socket#2: relay 的通道侧 ←→ 远端
    task = asyncio.create_task(relay.relay(ra, wa, rb, wb))
    return cw, cr, fw, fr, task, ra


@pytest.mark.asyncio
async def test_bidirectional_data():
    cw, cr, fw, fr, task, relay_reader = await make_relay_links()
    cw.write(b"ping")
    await cw.drain()
    assert await asyncio.wait_for(fr.read(100), 1) == b"ping"
    fw.write(b"pong")
    await fw.drain()
    assert await asyncio.wait_for(cr.read(100), 1) == b"pong"
    # 双方彻底关闭 → relay 正常结束并关闭两端
    cw.close()
    fw.close()
    await asyncio.wait_for(task, 2)


@pytest.mark.asyncio
async def test_eof_is_forwarded():
    cw, cr, fw, fr, task, relay_reader = await make_relay_links()
    cw.write(b"request")
    await cw.drain()
    assert await asyncio.wait_for(fr.read(100), 1) == b"request"
    # 客户端一侧单向结束：EOF 应被传递到对端
    cw.write_eof()
    assert await asyncio.wait_for(fr.read(100), 1) == b""
    # 反向结束后 relay 收尾并关闭两端
    fw.close()
    await asyncio.wait_for(task, 2)


@pytest.mark.asyncio
async def test_error_closes_both_ends():
    cw, cr, fw, fr, task, relay_reader = await make_relay_links()
    # 注入传输层异常（如连接被重置）
    relay_reader.set_exception(ConnectionResetError())
    with pytest.raises(ConnectionResetError):
        await asyncio.wait_for(task, 2)
    # relay 已关闭它持有的两个写端，两侧端点均读到 EOF
    assert await asyncio.wait_for(fr.read(100), 1) == b""
    assert await asyncio.wait_for(cr.read(100), 1) == b""


@pytest.mark.asyncio
async def test_relay_cancellable():
    cw, cr, fw, fr, task, relay_reader = await make_relay_links()
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
