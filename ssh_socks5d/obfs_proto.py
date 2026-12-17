"""HTTP 混淆隧道的握手鉴权, AEAD 加密, 内层帧与 RFC 6455 编解码."""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import socks5

PSK_LEN = 32
NONCE_LEN = 16
HMAC_TAG_LEN = 16
TOKEN_LEN = 4 + NONCE_LEN + HMAC_TAG_LEN
TOKEN_SKEW_SECONDS = 60
REPLAY_TTL_SECONDS = 120.0
REPLAY_MAX_ENTRIES = 65536

MAX_HTTP_HEADER_BYTES = 8192
MAX_WS_FRAME_BYTES = 65536
HTTP_HANDSHAKE_TIMEOUT = 10.0

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OP_CONTINUATION = 0x00
WS_OP_TEXT = 0x01
WS_OP_BINARY = 0x02
WS_OP_CLOSE = 0x08
WS_OP_PING = 0x09
WS_OP_PONG = 0x0A

DIR_S2C_INIT = b"I"
DIR_C2S = b"C"
DIR_S2C = b"S"

MSG_SERVER_HELLO = 0x01
MSG_OPEN = 0x02
MSG_OPEN_OK = 0x03
MSG_OPEN_ERR = 0x04
MSG_DATA = 0x05
MSG_EOF = 0x06
MSG_RST = 0x07
MSG_WINDOW_UPDATE = 0x08
MSG_PROBE = 0x09
MSG_PROBE_RES = 0x0A

DEFAULT_COOKIE_NAME = "_session"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class ObfsProtoError(Exception):
    """混淆协议解析, 校验或传输失败."""


class AuthError(ObfsProtoError):
    """握手鉴权失败."""


class ReplayError(AuthError):
    """检测到重复使用的握手 nonce."""


class WebSocketClosed(ObfsProtoError):
    """对端发送 WebSocket Close 或连接结束."""

    def __init__(self, code: int = 1000, reason: str = "") -> None:
        super().__init__(f"websocket closed ({code}): {reason}")
        self.code = code
        self.reason = reason


@dataclass
class ObfsClientConfig:
    """HTTP 混淆客户端连接配置."""

    connect_host: str
    connect_port: int
    ws_path: str
    host_header: str
    psk: bytes
    use_tls: bool = False
    cookie_name: str = DEFAULT_COOKIE_NAME
    user_agent: str = DEFAULT_USER_AGENT
    ping_interval: float = 20.0
    handshake_timeout: float = HTTP_HANDSHAKE_TIMEOUT


@dataclass
class HttpRequest:
    """解析后的 HTTP/1.1 请求头."""

    method: str
    raw_target: str
    path: str
    query: str
    version: str
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]


def load_psk(path: str | Path) -> bytes:
    """从文件读取 32 字节 PSK, 支持 64 位十六进制或 Base64."""
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ObfsProtoError(f"无法读取 PSK 文件: {exc}") from exc
    if not text:
        raise ObfsProtoError("PSK 文件为空")
    if len(text) == PSK_LEN * 2:
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = b""
        if len(raw) == PSK_LEN:
            return raw
    # 兼容标准 Base64 与 urlsafe Base64 (允许省略尾部 '=')
    padded = text + "=" * (-len(text) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = decoder(padded.encode("ascii"))
        except (binascii.Error, ValueError):
            continue
        if len(raw) == PSK_LEN:
            return raw
    raise ObfsProtoError("PSK 必须是 32 字节 (64 位十六进制或 Base64)")


def _compute_token_mac(
    psk: bytes, ts_bytes: bytes, client_nonce: bytes, ws_path: str
) -> bytes:
    msg = ts_bytes + client_nonce + ws_path.encode("utf-8")
    return hmac.new(psk, msg, hashlib.sha256).digest()[:HMAC_TAG_LEN]


def make_auth_token(
    psk: bytes,
    ws_path: str,
    ts: int | None = None,
    client_nonce: bytes | None = None,
) -> tuple[str, bytes]:
    """生成 (urlsafe_base64_token, client_nonce)."""
    if len(psk) != PSK_LEN:
        raise ObfsProtoError("PSK 长度错误")
    now = int(time.time()) if ts is None else int(ts)
    nonce = os.urandom(NONCE_LEN) if client_nonce is None else client_nonce
    if len(nonce) != NONCE_LEN:
        raise ObfsProtoError("client_nonce 长度错误")
    ts_bytes = struct.pack("!I", now)
    mac = _compute_token_mac(psk, ts_bytes, nonce, ws_path)
    token = base64.urlsafe_b64encode(ts_bytes + nonce + mac).decode("ascii").rstrip("=")
    return token, nonce


def verify_auth_token(
    psk: bytes,
    ws_path: str,
    token_str: str,
    now: int | None = None,
    skew: int = TOKEN_SKEW_SECONDS,
) -> bytes:
    """校验动态令牌, 通过后返回 16 字节 client_nonce."""
    if not token_str:
        raise AuthError("empty token")
    padded = token_str + "=" * (-len(token_str) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise AuthError("malformed token encoding") from exc
    if len(raw) != TOKEN_LEN:
        raise AuthError("invalid token length")

    ts_bytes = raw[:4]
    client_nonce = raw[4 : 4 + NONCE_LEN]
    tag = raw[4 + NONCE_LEN :]
    ts = struct.unpack("!I", ts_bytes)[0]
    cur = int(time.time()) if now is None else int(now)
    if abs(cur - ts) > skew:
        raise AuthError("token timestamp out of window")

    expected = _compute_token_mac(psk, ts_bytes, client_nonce, ws_path)
    if not hmac.compare_digest(tag, expected):
        raise AuthError("token hmac mismatch")
    return client_nonce


def parse_cookie_value(cookie_header: str, name: str) -> str | None:
    """从 Cookie 请求头中提取指定键的值."""
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        key, sep, val = part.strip().partition("=")
        if sep and key.strip() == name:
            return val.strip()
    return None


class ReplayCache:
    """基于滑动窗口的 client_nonce 去重缓存."""

    def __init__(
        self,
        ttl: float = REPLAY_TTL_SECONDS,
        max_entries: int = REPLAY_MAX_ENTRIES,
        clock=time.monotonic,
    ) -> None:
        self._ttl = ttl
        self._max = max_entries
        self._clock = clock
        self._seen: OrderedDict[bytes, float] = OrderedDict()

    def _evict(self, now: float) -> None:
        cutoff = now - self._ttl
        while self._seen:
            _k, ts = next(iter(self._seen.items()))
            if ts > cutoff:
                break
            self._seen.popitem(last=False)
        while len(self._seen) >= self._max:
            self._seen.popitem(last=False)

    def check_and_add(self, nonce: bytes) -> bool:
        """若 nonce 未在时间窗内出现过则记录并返回 True; 否则返回 False."""
        now = self._clock()
        self._evict(now)
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        return True


def _hkdf_derive(psk: bytes, salt: bytes, info: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(psk)


def derive_init_key(psk: bytes, client_nonce: bytes) -> bytes:
    """派生 SERVER_HELLO 使用的初始化加密密钥."""
    return _hkdf_derive(psk, client_nonce, b"ssh-obfs-init")


def derive_session_keys(
    psk: bytes, client_nonce: bytes, server_nonce: bytes
) -> tuple[bytes, bytes]:
    """派生方向隔离的 (c2s_key, s2c_key)."""
    salt = client_nonce + server_nonce
    c2s = _hkdf_derive(psk, salt, b"c2s-aead")
    s2c = _hkdf_derive(psk, salt, b"s2c-aead")
    return c2s, s2c


class AEADCipher:
    """严格单调序号 nonce 的 ChaCha20-Poly1305 通道加密器."""

    def __init__(self, key: bytes, direction: bytes) -> None:
        self._aead = ChaCha20Poly1305(key)
        self._dir = direction
        self._seq = 0

    def _params(self, seq: int) -> tuple[bytes, bytes]:
        seq_bytes = seq.to_bytes(8, "big")
        nonce = b"\x00\x00\x00\x00" + seq_bytes
        aad = self._dir + seq_bytes
        return nonce, aad

    def seal(self, plaintext: bytes) -> bytes:
        nonce, aad = self._params(self._seq)
        ciphertext = self._aead.encrypt(nonce, plaintext, aad)
        self._seq += 1
        return ciphertext

    def open(self, ciphertext: bytes) -> bytes:
        nonce, aad = self._params(self._seq)
        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise ObfsProtoError("AEAD authentication failed") from exc
        self._seq += 1
        return plaintext


def _default_pad_len(msg_type: int, payload_len: int) -> int:
    # 控制帧与短包增加较大随机填充范围，大包减少额外开销
    if msg_type != MSG_DATA or payload_len <= 512:
        return 16 + (os.urandom(1)[0] % 113)  # 16..128 字节
    return os.urandom(1)[0] % 65  # 0..64 字节


def encode_inner_frame(
    stream_id: int,
    msg_type: int,
    payload: bytes = b"",
    flags: int = 0,
    pad_len: int | None = None,
) -> bytes:
    """编码带随机填充的内层明文帧."""
    if len(payload) > 65535:
        raise ObfsProtoError("inner payload too large")
    plen = _default_pad_len(msg_type, len(payload)) if pad_len is None else pad_len
    if not 0 <= plen <= 65535:
        raise ObfsProtoError("invalid pad_len")
    head = struct.pack("!IBBH", stream_id, msg_type, flags, len(payload))
    tail = struct.pack("!H", plen) + os.urandom(plen)
    return head + payload + tail


def decode_inner_frame(raw: bytes) -> tuple[int, int, int, bytes]:
    """解析内层明文帧并返回 (stream_id, msg_type, flags, payload)."""
    if len(raw) < 10:
        raise ObfsProtoError("inner frame truncated")
    stream_id, msg_type, flags, payload_len = struct.unpack("!IBBH", raw[:8])
    pad_pos = 8 + payload_len
    if pad_pos + 2 > len(raw):
        raise ObfsProtoError("inner frame payload out of bounds")
    payload = raw[8:pad_pos]
    (pad_len,) = struct.unpack("!H", raw[pad_pos : pad_pos + 2])
    if pad_pos + 2 + pad_len != len(raw):
        raise ObfsProtoError("inner frame length mismatch")
    return stream_id, msg_type, flags, payload


def encode_target(host: str, port: int) -> bytes:
    """复用 SOCKS5 地址编码格式打包目标主机与端口."""
    if not 1 <= port <= 65535:
        raise ObfsProtoError(f"invalid target port: {port}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("idna")
        if not 1 <= len(encoded) <= 255:
            raise ObfsProtoError("invalid target domain length")
        addr = bytes([socks5.ATYP_DOMAIN, len(encoded)]) + encoded
    else:
        atyp = socks5.ATYP_IPV4 if ip.version == 4 else socks5.ATYP_IPV6
        addr = bytes([atyp]) + ip.packed
    return addr + struct.pack("!H", port)


def decode_target(data: bytes) -> tuple[str, int]:
    """解码 SOCKS5 地址编码格式的目标主机与端口."""
    if len(data) < 4:
        raise ObfsProtoError("target address truncated")
    atyp = data[0]
    if atyp == socks5.ATYP_IPV4:
        if len(data) != 1 + 4 + 2:
            raise ObfsProtoError("invalid IPv4 target length")
        host = str(ipaddress.IPv4Address(data[1:5]))
        port_off = 5
    elif atyp == socks5.ATYP_IPV6:
        if len(data) != 1 + 16 + 2:
            raise ObfsProtoError("invalid IPv6 target length")
        host = str(ipaddress.IPv6Address(data[1:17]))
        port_off = 17
    elif atyp == socks5.ATYP_DOMAIN:
        dlen = data[1]
        if dlen == 0 or len(data) != 2 + dlen + 2:
            raise ObfsProtoError("invalid domain target length")
        try:
            host = data[2 : 2 + dlen].decode("idna")
        except UnicodeDecodeError as exc:
            raise ObfsProtoError("invalid domain encoding") from exc
        port_off = 2 + dlen
    else:
        raise ObfsProtoError(f"unsupported atyp: {atyp}")
    (port,) = struct.unpack("!H", data[port_off : port_off + 2])
    if port == 0:
        raise ObfsProtoError("invalid port 0")
    return host, port


def compute_ws_accept(ws_key: str) -> str:
    """按 RFC 6455 计算 Sec-WebSocket-Accept."""
    digest = hashlib.sha1(ws_key.strip().encode("ascii") + WS_GUID).digest()
    return base64.b64encode(digest).decode("ascii")


def _xor_mask(data: bytes, mask_key: bytes) -> bytes:
    if not data:
        return b""
    m0, m1, m2, m3 = mask_key
    buf = bytearray(data)
    for i in range(len(buf)):
        mod = i & 3
        if mod == 0:
            buf[i] ^= m0
        elif mod == 1:
            buf[i] ^= m1
        elif mod == 2:
            buf[i] ^= m2
        else:
            buf[i] ^= m3
    return bytes(buf)


def encode_ws_frame(
    opcode: int, payload: bytes, mask: bool, fin: bool = True
) -> bytes:
    """编码单条 RFC 6455 WebSocket 帧."""
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00
    if length < 126:
        header = bytes([first, mask_bit | length])
    elif length <= 65535:
        header = struct.pack("!BBH", first, mask_bit | 126, length)
    else:
        header = struct.pack("!BBQ", first, mask_bit | 127, length)
    if mask:
        key = os.urandom(4)
        return header + key + _xor_mask(payload, key)
    return header + payload


async def _read_single_ws_frame(
    reader: asyncio.StreamReader,
    expect_masked: bool,
    max_payload: int,
) -> tuple[bool, int, bytes]:
    try:
        b1, b2 = await reader.readexactly(2)
    except asyncio.IncompleteReadError as exc:
        raise WebSocketClosed(1006, "unexpected EOF") from exc

    fin = bool(b1 & 0x80)
    rsv = b1 & 0x70
    if rsv != 0:
        raise ObfsProtoError("non-zero WebSocket RSV bits")
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    if masked != expect_masked:
        raise ObfsProtoError("unexpected WebSocket mask flag")

    length = b2 & 0x7F
    try:
        if length == 126:
            (length,) = struct.unpack("!H", await reader.readexactly(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", await reader.readexactly(8))
    except asyncio.IncompleteReadError as exc:
        raise WebSocketClosed(1006, "truncated length") from exc

    if opcode >= 0x08 and (not fin or length > 125):
        raise ObfsProtoError("invalid WebSocket control frame")
    if length > max_payload:
        raise ObfsProtoError("WebSocket frame exceeds max_payload")

    mask_key = b""
    if masked:
        try:
            mask_key = await reader.readexactly(4)
        except asyncio.IncompleteReadError as exc:
            raise WebSocketClosed(1006, "truncated mask key") from exc
    try:
        payload = await reader.readexactly(length) if length else b""
    except asyncio.IncompleteReadError as exc:
        raise WebSocketClosed(1006, "truncated payload") from exc
    if masked:
        payload = _xor_mask(payload, mask_key)
    return fin, opcode, payload


async def read_ws_frame(
    reader: asyncio.StreamReader,
    expect_masked: bool,
    max_payload: int = MAX_WS_FRAME_BYTES,
    on_control=None,
) -> tuple[int, bytes]:
    """读取完整 WebSocket 消息 (支持分片重组并过滤中间控制帧)."""
    fragments: list[bytes] = []
    msg_opcode: int | None = None
    total = 0

    while True:
        fin, opcode, payload = await _read_single_ws_frame(
            reader, expect_masked, max_payload
        )
        if opcode >= 0x08:
            if msg_opcode is None:
                return opcode, payload
            if on_control is not None:
                await on_control(opcode, payload)
            continue

        if msg_opcode is None:
            if opcode == WS_OP_CONTINUATION:
                raise ObfsProtoError("unexpected continuation frame")
            msg_opcode = opcode
        else:
            if opcode != WS_OP_CONTINUATION:
                raise ObfsProtoError("expected continuation frame")

        total += len(payload)
        if total > max_payload:
            raise ObfsProtoError("fragmented WebSocket message exceeds max_payload")
        fragments.append(payload)
        if fin:
            return msg_opcode, b"".join(fragments)


async def _read_header_lines(
    reader: asyncio.StreamReader, max_bytes: int, timeout: float
) -> list[str] | None:
    """按行严格读取 HTTP 头部，确保不预读后续 WebSocket 帧字节."""
    lines: list[str] = []
    total = 0
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise ObfsProtoError("HTTP header read timeout")
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=remaining)
        except asyncio.TimeoutError as exc:
            raise ObfsProtoError("HTTP header read timeout") from exc
        if not line:
            if not lines:
                return None
            raise ObfsProtoError("unexpected EOF in HTTP headers")
        total += len(line)
        if total > max_bytes:
            raise ObfsProtoError("HTTP headers too large")
        if not line.endswith(b"\n"):
            raise ObfsProtoError("malformed HTTP line ending")
        stripped = line[:-2] if line.endswith(b"\r\n") else line[:-1]
        if not stripped:
            if not lines:
                continue  # 忽略前导空行 (RFC 9112)
            return lines
        try:
            lines.append(stripped.decode("latin-1"))
        except UnicodeDecodeError as exc:
            raise ObfsProtoError("invalid HTTP header encoding") from exc


async def read_http_request(
    reader: asyncio.StreamReader,
    max_bytes: int = MAX_HTTP_HEADER_BYTES,
    timeout: float = HTTP_HANDSHAKE_TIMEOUT,
) -> HttpRequest | None:
    """读取并解析 HTTP/1.1 请求头; 干净 EOF 返回 None."""
    lines = await _read_header_lines(reader, max_bytes, timeout)
    if lines is None:
        return None
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise ObfsProtoError("invalid HTTP request line")
    method, raw_target, version = parts
    if not version.startswith("HTTP/1."):
        raise ObfsProtoError("unsupported HTTP version")
    path, _, query = raw_target.partition("?")
    headers: dict[str, str] = {}
    raw_headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise ObfsProtoError("malformed HTTP header line")
        cname = name.strip().lower()
        cval = value.strip()
        raw_headers.append((name.strip(), cval))
        if cname in headers:
            headers[cname] = f"{headers[cname]}, {cval}"
        else:
            headers[cname] = cval
    return HttpRequest(
        method=method.upper(),
        raw_target=raw_target,
        path=path,
        query=query,
        version=version,
        headers=headers,
        raw_headers=raw_headers,
    )


async def read_http_response_head(
    reader: asyncio.StreamReader,
    max_bytes: int = MAX_HTTP_HEADER_BYTES,
    timeout: float = HTTP_HANDSHAKE_TIMEOUT,
) -> tuple[int, str, dict[str, str]]:
    """读取 HTTP/1.1 响应状态行与头部."""
    lines = await _read_header_lines(reader, max_bytes, timeout)
    if not lines:
        raise ObfsProtoError("empty HTTP response")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1."):
        raise ObfsProtoError("invalid HTTP status line")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise ObfsProtoError("invalid HTTP status code") from exc
    reason = parts[2] if len(parts) > 2 else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep:
            raise ObfsProtoError("malformed HTTP response header")
        cname = name.strip().lower()
        cval = value.strip()
        if cname in headers:
            headers[cname] = f"{headers[cname]}, {cval}"
        else:
            headers[cname] = cval
    return status, reason, headers


def build_ws_upgrade_request(
    host_header: str,
    ws_path: str,
    cookie_name: str,
    token: str,
    user_agent: str = DEFAULT_USER_AGENT,
    ws_key: str | None = None,
) -> tuple[bytes, str]:
    """构造标准 HTTP/1.1 WebSocket 升级请求及期待的 Sec-WebSocket-Accept."""
    key = ws_key or base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = compute_ws_accept(key)
    lines = [
        f"GET {ws_path} HTTP/1.1",
        f"Host: {host_header}",
        f"User-Agent: {user_agent}",
        "Accept: */*",
        "Accept-Language: en-US,en;q=0.9",
        f"Cookie: {cookie_name}={token}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("latin-1"), expected_accept


def build_ws_upgrade_response(
    ws_accept: str, server_header: str = "nginx"
) -> bytes:
    """构造标准 101 Switching Protocols 响应."""
    lines = [
        "HTTP/1.1 101 Switching Protocols",
        f"Server: {server_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {ws_accept}",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("latin-1")


class WebSocketTransport:
    """RFC 6455 二进制帧双向传输封装 (自动处理 Ping/Pong 与 Close)."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        is_client: bool,
        max_payload: int = MAX_WS_FRAME_BYTES,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._is_client = is_client
        self._max_payload = max_payload
        self._write_lock = asyncio.Lock()
        self._pong_event = asyncio.Event()
        self._closed = False

    @property
    def is_closing(self) -> bool:
        return self._closed or self._writer.is_closing()

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        frame = encode_ws_frame(opcode, payload, mask=self._is_client, fin=True)
        async with self._write_lock:
            if self._writer.is_closing():
                raise WebSocketClosed(1006, "transport closing")
            self._writer.write(frame)
            await self._writer.drain()

    async def send_binary(self, payload: bytes) -> None:
        await self._send_frame(WS_OP_BINARY, payload)

    async def send_ping(self, payload: bytes = b"") -> None:
        self._pong_event.clear()
        await self._send_frame(WS_OP_PING, payload[:125])

    async def send_pong(self, payload: bytes = b"") -> None:
        await self._send_frame(WS_OP_PONG, payload[:125])

    async def send_close(self, code: int = 1000) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._send_frame(WS_OP_CLOSE, struct.pack("!H", code))
        except Exception:  # noqa: BLE001
            pass

    async def _handle_control(self, opcode: int, payload: bytes) -> None:
        if opcode == WS_OP_PING:
            try:
                await self.send_pong(payload)
            except Exception:  # noqa: BLE001
                pass
        elif opcode == WS_OP_PONG:
            self._pong_event.set()
        elif opcode == WS_OP_CLOSE:
            code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1000
            await self.send_close(code)
            raise WebSocketClosed(code, "peer sent close")

    async def recv_binary(self) -> bytes:
        """读取下一条完整二进制帧; 遇到 Ping/Pong 自动响应, 遇到 Close 抛 WebSocketClosed."""
        expect_masked = not self._is_client
        while True:
            opcode, payload = await read_ws_frame(
                self._reader,
                expect_masked=expect_masked,
                max_payload=self._max_payload,
                on_control=self._handle_control,
            )
            if opcode >= 0x08:
                await self._handle_control(opcode, payload)
                continue
            if opcode != WS_OP_BINARY:
                raise ObfsProtoError(f"unexpected WebSocket opcode: {opcode}")
            return payload

    async def wait_pong(self, timeout: float) -> None:
        await asyncio.wait_for(self._pong_event.wait(), timeout=timeout)

    def close(self) -> None:
        self._closed = True
        try:
            self._writer.close()
        except Exception:  # noqa: BLE001
            pass

    async def wait_closed(self) -> None:
        try:
            await self._writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
