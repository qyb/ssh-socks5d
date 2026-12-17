"""业务通道的双向字节转发。

单方向 EOF 时向对端传递半关闭，允许反向数据传完。异常或取消时
立即关闭两端。不在内存中缓存数据，因此没有可回放的内容。
"""

from __future__ import annotations

import asyncio
import logging

logger = logging.getLogger("ssh_socks5d.relay")

CHUNK = 65536


async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    """从 src 复制到 dst，EOF 时对 dst 传递半关闭。"""
    while True:
        data = await src.read(CHUNK)
        if not data:
            break
        dst.write(data)
        await dst.drain()
    try:
        dst.write_eof()
    except (ConnectionError, OSError, RuntimeError):
        pass


def close_writer(writer: asyncio.StreamWriter) -> None:
    """尽力关闭一端；关闭失败不影响其他清理路径。"""
    try:
        writer.close()
    except Exception:  # noqa: BLE001
        pass


async def relay(
    socks_reader: asyncio.StreamReader,
    socks_writer: asyncio.StreamWriter,
    chan_reader: asyncio.StreamReader,
    chan_writer: asyncio.StreamWriter,
) -> None:
    """双向复制，直至两个方向都结束。异常时关闭两端并向上抛出。"""
    a2b = asyncio.ensure_future(_pump(socks_reader, chan_writer))
    b2a = asyncio.ensure_future(_pump(chan_reader, socks_writer))
    tasks = {a2b, b2a}
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
        if pending:
            # 某个方向异常或被取消：停止另一方向并关闭两端。
            for task in pending:
                task.cancel()
            await asyncio.wait(pending, timeout=1.0)
            # 重新抛出首个异常，便于上层区分通道断开原因。
            for task in done:
                if not task.cancelled() and task.exception() is not None:
                    raise task.exception()  # type: ignore[misc]
        else:
            # 两个方向都正常结束（半关闭已传递）。
            pass
        for task in done:
            if not task.cancelled() and task.exception() is not None:
                raise task.exception()  # type: ignore[misc]
    finally:
        for task in (a2b, b2a):
            if not task.done():
                task.cancel()
        close_writer(socks_writer)
        close_writer(chan_writer)
