"""SOCKS5 协商与解析的单元测试。"""

import asyncio

import pytest

from ssh_socks5d import socks5


class MockWriter:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def make_reader(data: bytes = b"") -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    if data:
        reader.feed_data(data)
    reader.feed_eof()
    return reader


@pytest.mark.asyncio
async def test_handshake_ipv4_connect():
    reader = make_reader(
        bytes([5, 1, 0])                       # 方式协商：仅 no-auth
        + bytes([5, 1, 0, 1]) + bytes([10, 1, 2, 3]) + (443).to_bytes(2, "big")
    )
    writer = MockWriter()
    req = await socks5.perform_handshake(reader, writer)
    assert req.host == "10.1.2.3"
    assert req.port == 443
    assert bytes(writer.data) == bytes([5, 0])  # 选中 no-auth


@pytest.mark.asyncio
async def test_handshake_domain():
    name = b"example.org"
    reader = make_reader(
        bytes([5, 1, 0])
        + bytes([5, 1, 0, 3, len(name)]) + name + (8080).to_bytes(2, "big")
    )
    writer = MockWriter()
    req = await socks5.perform_handshake(reader, writer)
    assert req.host == "example.org"
    assert req.port == 8080


@pytest.mark.asyncio
async def test_handshake_ipv6():
    addr = bytes.fromhex("20010db8000000000000000000000001")
    reader = make_reader(
        bytes([5, 1, 0])
        + bytes([5, 1, 0, 4]) + addr + (22).to_bytes(2, "big")
    )
    writer = MockWriter()
    req = await socks5.perform_handshake(reader, writer)
    assert req.host == "2001:db8::1"
    assert req.port == 22


@pytest.mark.asyncio
async def test_no_acceptable_method():
    reader = make_reader(bytes([5, 1, 1]))  # 只提供用户名口令
    writer = MockWriter()
    with pytest.raises(socks5.Socks5Error):
        await socks5.perform_handshake(reader, writer)
    assert bytes(writer.data) == bytes([5, 0xFF])


@pytest.mark.asyncio
async def test_bind_command_rejected():
    reader = make_reader(
        bytes([5, 1, 0]) + bytes([5, 2, 0, 1]) + bytes([0, 0, 0, 0])
        + (80).to_bytes(2, "big")
    )
    writer = MockWriter()
    with pytest.raises(socks5.Socks5Error) as exc:
        await socks5.perform_handshake(reader, writer)
    assert exc.value.reply == socks5.REP_COMMAND_NOT_SUPPORTED


@pytest.mark.asyncio
async def test_unknown_atyp_rejected():
    reader = make_reader(
        bytes([5, 1, 0]) + bytes([5, 1, 0, 0x55])
    )
    writer = MockWriter()
    with pytest.raises(socks5.Socks5Error) as exc:
        await socks5.perform_handshake(reader, writer)
    assert exc.value.reply == socks5.REP_ADDRESS_TYPE_NOT_SUPPORTED


@pytest.mark.asyncio
async def test_bad_version_rejected():
    reader = make_reader(bytes([4, 1, 0]))
    with pytest.raises(socks5.Socks5Error):
        await socks5.perform_handshake(reader, MockWriter())


@pytest.mark.asyncio
async def test_client_disconnect_during_handshake():
    reader = make_reader(b"\x05")  # 截断
    with pytest.raises(socks5.Socks5Error):
        await socks5.perform_handshake(reader, MockWriter())


@pytest.mark.asyncio
async def test_handshake_timeout(monkeypatch):
    monkeypatch.setattr(socks5, "HANDSHAKE_TIMEOUT", 0.05)
    reader = asyncio.StreamReader()  # 永远不来数据
    with pytest.raises(socks5.Socks5Error):
        await socks5.perform_handshake(reader, MockWriter())


def test_reply_bytes():
    assert socks5.build_reply(socks5.REP_SUCCEEDED) == (
        bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
    )
