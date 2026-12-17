"""SOCKS5 协商与 CONNECT 解析。

按 RFC 1928 处理免认证的 CONNECT 请求。所有读取限时且限量，
解析失败按协议返回错误码后由调用方关闭连接。
"""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

VER_SOCKS5 = 0x05
METHOD_NO_AUTH = 0x00
METHOD_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
CMD_BIND = 0x02
CMD_UDP_ASSOCIATE = 0x03

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NETWORK_UNREACHABLE = 0x03
REP_HOST_UNREACHABLE = 0x04
REP_CONNECTION_REFUSED = 0x05
REP_TTL_EXPIRED = 0x06
REP_COMMAND_NOT_SUPPORTED = 0x07
REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

# 握手阶段每一步的读取限时。
HANDSHAKE_TIMEOUT = 10.0


class Socks5Error(Exception):
    """握手失败，携带应返回给客户端的 REP 码。"""

    def __init__(self, reply: int, reason: str) -> None:
        super().__init__(reason)
        self.reply = reply


@dataclass
class ConnectRequest:
    """解析完成的 CONNECT 请求。"""

    host: str
    port: int


async def _read_exact(
    reader: asyncio.StreamReader, n: int, timeout: float | None = None
) -> bytes:
    if timeout is None:
        timeout = HANDSHAKE_TIMEOUT
    try:
        return await asyncio.wait_for(reader.readexactly(n), timeout)
    except asyncio.IncompleteReadError as exc:
        raise Socks5Error(REP_GENERAL_FAILURE, "client closed during handshake") from exc
    except asyncio.TimeoutError as exc:
        raise Socks5Error(REP_GENERAL_FAILURE, "handshake timeout") from exc


async def _send_method(writer: asyncio.StreamWriter, method: int) -> None:
    writer.write(bytes([VER_SOCKS5, method]))
    await writer.drain()


async def perform_handshake(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> ConnectRequest:
    """完成方式协商并解析 CONNECT。失败时已尽力回写错误响应。"""
    head = await _read_exact(reader, 2)
    if head[0] != VER_SOCKS5:
        raise Socks5Error(REP_GENERAL_FAILURE, "unsupported socks version")
    nmethods = head[1]
    if nmethods == 0:
        raise Socks5Error(REP_GENERAL_FAILURE, "empty method list")
    methods = await _read_exact(reader, nmethods)

    if METHOD_NO_AUTH not in methods:
        try:
            await _send_method(writer, METHOD_NO_ACCEPTABLE)
        except (ConnectionError, OSError):
            pass
        raise Socks5Error(REP_GENERAL_FAILURE, "no acceptable auth method")

    await _send_method(writer, METHOD_NO_AUTH)

    head = await _read_exact(reader, 4)
    _ver, cmd, _rsv, atyp = head[0], head[1], head[2], head[3]
    if cmd != CMD_CONNECT:
        raise Socks5Error(REP_COMMAND_NOT_SUPPORTED, "only CONNECT is supported")

    if atyp == ATYP_IPV4:
        raw = await _read_exact(reader, 4)
        host = ".".join(str(b) for b in raw)
    elif atyp == ATYP_DOMAIN:
        dlen = (await _read_exact(reader, 1))[0]
        if dlen == 0:
            raise Socks5Error(REP_GENERAL_FAILURE, "empty domain name")
        raw = await _read_exact(reader, dlen)
        host = raw.decode("idna")
    elif atyp == ATYP_IPV6:
        raw = await _read_exact(reader, 16)
        host = str(ipaddress.IPv6Address(raw))
    else:
        raise Socks5Error(REP_ADDRESS_TYPE_NOT_SUPPORTED, "unsupported address type")

    port = int.from_bytes(await _read_exact(reader, 2), "big")
    if port == 0:
        raise Socks5Error(REP_GENERAL_FAILURE, "invalid port 0")
    return ConnectRequest(host=host, port=port)


def build_reply(reply: int) -> bytes:
    """构造 SOCKS5 响应，BND.ADDR 使用 0.0.0.0:0。"""
    return bytes([VER_SOCKS5, reply, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])


async def send_reply(writer: asyncio.StreamWriter, reply: int) -> None:
    writer.write(build_reply(reply))
    try:
        await writer.drain()
    except (ConnectionError, OSError):
        pass
