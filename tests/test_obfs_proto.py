"""obfs_proto 协议与加解密单元测试。"""

from __future__ import annotations

import asyncio
import base64
import os
import struct

import pytest

from ssh_socks5d import obfs_proto


def _fake_psk() -> bytes:
    return bytes(range(32))


def test_load_psk_hex_and_base64_and_invalid(tmp_path):
    raw = os.urandom(32)
    hex_file = tmp_path / "psk.hex"
    hex_file.write_text(raw.hex() + "\n", encoding="utf-8")
    assert obfs_proto.load_psk(hex_file) == raw

    b64_file = tmp_path / "psk.b64"
    b64_file.write_text(base64.urlsafe_b64encode(raw).decode() + "\n", encoding="utf-8")
    assert obfs_proto.load_psk(b64_file) == raw

    bad_file = tmp_path / "bad.psk"
    bad_file.write_text("tooshort", encoding="utf-8")
    with pytest.raises(obfs_proto.ObfsProtoError):
        obfs_proto.load_psk(bad_file)

    with pytest.raises(obfs_proto.ObfsProtoError):
        obfs_proto.load_psk(tmp_path / "missing.psk")


def test_auth_token_roundtrip_tamper_skew_and_replay():
    psk = _fake_psk()
    ws_path = "/api/v1/stream"
    token, nonce = obfs_proto.make_auth_token(psk, ws_path, ts=1_700_000_000)
    assert len(nonce) == 16

    # 正常校验
    verified_nonce = obfs_proto.verify_auth_token(
        psk, ws_path, token, now=1_700_000_030
    )
    assert verified_nonce == nonce

    # 路径不同必须失败
    with pytest.raises(obfs_proto.AuthError):
        obfs_proto.verify_auth_token(psk, "/other", token, now=1_700_000_030)

    # 时间窗外必须失败
    with pytest.raises(obfs_proto.AuthError):
        obfs_proto.verify_auth_token(psk, ws_path, token, now=1_700_000_100)

    # 篡改令牌必须失败
    raw = bytearray(base64.urlsafe_b64decode(token + "=="))
    raw[-1] ^= 0xFF
    bad_token = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    with pytest.raises(obfs_proto.AuthError):
        obfs_proto.verify_auth_token(psk, ws_path, bad_token, now=1_700_000_030)

    # ReplayCache 防重放与 TTL 过期淘汰
    now = 100.0
    cache = obfs_proto.ReplayCache(ttl=120.0, max_entries=2, clock=lambda: now)
    assert cache.check_and_add(b"a" * 16) is True
    assert cache.check_and_add(b"a" * 16) is False
    assert cache.check_and_add(b"b" * 16) is True
    # 超过 max_entries 后触发容量淘汰
    assert cache.check_and_add(b"c" * 16) is True
    now += 121.0
    assert cache.check_and_add(b"b" * 16) is True


def test_aead_direction_isolation_and_strict_seq():
    psk = _fake_psk()
    c_nonce = b"\x01" * 16
    s_nonce = b"\x02" * 16
    c2s_key, s2c_key = obfs_proto.derive_session_keys(psk, c_nonce, s_nonce)
    assert c2s_key != s2c_key

    sender = obfs_proto.AEADCipher(c2s_key, obfs_proto.DIR_C2S)
    receiver = obfs_proto.AEADCipher(c2s_key, obfs_proto.DIR_C2S)
    wrong_dir = obfs_proto.AEADCipher(c2s_key, obfs_proto.DIR_S2C)

    ct0 = sender.seal(b"hello-0")
    ct1 = sender.seal(b"hello-1")

    # 乱序先解 ct1 必须失败且不推进 seq
    with pytest.raises(obfs_proto.ObfsProtoError):
        receiver.open(ct1)
    # 跨方向 AAD 不一致必须失败
    with pytest.raises(obfs_proto.ObfsProtoError):
        wrong_dir.open(ct0)

    assert receiver.open(ct0) == b"hello-0"
    assert receiver.open(ct1) == b"hello-1"

    # 重放 ct1 必须失败
    with pytest.raises(obfs_proto.ObfsProtoError):
        receiver.open(ct1)


def test_inner_frame_and_target_encoding():
    raw = obfs_proto.encode_inner_frame(
        stream_id=7,
        msg_type=obfs_proto.MSG_DATA,
        payload=b"payload-bytes",
        flags=0x01,
    )
    # 包含随机填充，因此总长度大于明文头尾+载荷
    assert len(raw) >= 10 + len(b"payload-bytes") + 16
    sid, mtype, flags, payload = obfs_proto.decode_inner_frame(raw)
    assert (sid, mtype, flags, payload) == (7, obfs_proto.MSG_DATA, 0x01, b"payload-bytes")

    # 截断或长度不一致必须报错
    with pytest.raises(obfs_proto.ObfsProtoError):
        obfs_proto.decode_inner_frame(raw[:-1])

    for host, port in [("example.com", 443), ("1.2.3.4", 80), ("2001:db8::1", 8443)]:
        encoded = obfs_proto.encode_target(host, port)
        dec_host, dec_port = obfs_proto.decode_target(encoded)
        assert (dec_host, dec_port) == (host, port)


@pytest.mark.asyncio
async def test_ws_frame_codec_fragmentation_and_mask_enforcement():
    # 分片帧重组 (client -> server 必须带 mask)
    part1 = obfs_proto.encode_ws_frame(
        obfs_proto.WS_OP_BINARY, b"abc", mask=True, fin=False
    )
    part2 = obfs_proto.encode_ws_frame(
        obfs_proto.WS_OP_CONTINUATION, b"def", mask=True, fin=True
    )
    reader = asyncio.StreamReader()
    reader.feed_data(part1 + part2)
    reader.feed_eof()

    opcode, data = await obfs_proto.read_ws_frame(reader, expect_masked=True)
    assert opcode == obfs_proto.WS_OP_BINARY
    assert data == b"abcdef"

    # 服务端要求客户端帧带 mask，未 mask 必须报错
    unmasked = obfs_proto.encode_ws_frame(
        obfs_proto.WS_OP_BINARY, b"xyz", mask=False, fin=True
    )
    reader2 = asyncio.StreamReader()
    reader2.feed_data(unmasked)
    reader2.feed_eof()
    with pytest.raises(obfs_proto.ObfsProtoError):
        await obfs_proto.read_ws_frame(reader2, expect_masked=True)

    # 超长帧必须拒绝
    oversized_hdr = struct.pack("!BBQ", 0x82, 127, obfs_proto.MAX_WS_FRAME_BYTES + 1)
    reader3 = asyncio.StreamReader()
    reader3.feed_data(oversized_hdr)
    reader3.feed_eof()
    with pytest.raises(obfs_proto.ObfsProtoError):
        await obfs_proto.read_ws_frame(reader3, expect_masked=False)


@pytest.mark.asyncio
async def test_http_request_parsing_and_cookie_extraction():
    req_bytes = (
        b"GET /api/v1/stream?foo=1 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Cookie: theme=dark; _session=abc_123-XYZ\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: keep-alive, Upgrade\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        b"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    reader = asyncio.StreamReader()
    reader.feed_data(req_bytes)
    reader.feed_eof()

    req = await obfs_proto.read_http_request(reader)
    assert req is not None
    assert req.method == "GET"
    assert req.path == "/api/v1/stream"
    assert req.headers["host"] == "example.com"
    assert obfs_proto.parse_cookie_value(req.headers["cookie"], "_session") == "abc_123-XYZ"
    assert (
        obfs_proto.compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==")
        == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    )
