"""HTTP 混淆代理服务端: 支持伪装站点回落, Nginx 反代与远端出站转发."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
import errno
import ipaddress
import logging
import mimetypes
from pathlib import Path
import signal
import socket
import sys
from urllib.parse import unquote

from . import mux, obfs_proto, relay, socks5

logger = logging.getLogger("ssh_socks5d.obfs_server")

_DEFAULT_INDEX_HTML = (
    b"<!DOCTYPE html><html><head><title>Welcome</title></head>"
    b"<body><h1>It works!</h1></body></html>"
)
_DEFAULT_404_HTML = (
    b"<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
    b"<body><h1>404 Not Found</h1></body></html>"
)
_MAX_DECOY_REQ_BODY = 1048576


@dataclass
class ServerConfig:
    """混淆服务端配置."""

    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    psk: bytes = b""
    ws_path: str = "/api/v1/stream"
    cookie_name: str = obfs_proto.DEFAULT_COOKIE_NAME
    server_header: str = "nginx"
    decoy_dir: str | None = None
    decoy_upstream: str | None = None
    deny_private: bool = False
    max_sessions: int = 64
    max_streams: int = mux.DEFAULT_MAX_STREAMS
    connect_timeout: float = 15.0
    probe_timeout: float = 6.0


def parse_host_port(value: str) -> tuple[str, int]:
    """解析 host:port 或 [IPv6]:port."""
    text = value.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or ":" not in text[end + 1 :]:
            raise argparse.ArgumentTypeError(f"无效地址 {value!r}, 应为 [IPv6]:port")
        host = text[1:end]
        port_text = text[end + 2 :]
    else:
        host, _, port_text = text.rpartition(":")
        if not host:
            raise argparse.ArgumentTypeError(f"无效地址 {value!r}, 应为 host:port")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"无效端口 {port_text!r}") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"端口超出范围: {port}")
    return host, port


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _map_os_error(exc: OSError) -> int:
    if isinstance(exc, ConnectionRefusedError) or exc.errno == errno.ECONNREFUSED:
        return socks5.REP_CONNECTION_REFUSED
    if exc.errno in (errno.ENETUNREACH,):
        return socks5.REP_NETWORK_UNREACHABLE
    if exc.errno in (errno.EHOSTUNREACH, errno.EAI_NONAME if hasattr(errno, "EAI_NONAME") else -2):
        return socks5.REP_HOST_UNREACHABLE
    return socks5.REP_GENERAL_FAILURE


def _header_has_token(header_val: str | None, token: str) -> bool:
    if not header_val:
        return False
    target = token.lower()
    return any(part.strip().lower() == target for part in header_val.split(","))


class ObfsServer:
    """HTTP/1.1 伪装与 WebSocket 多路复用服务端."""

    def __init__(self, config: ServerConfig) -> None:
        self._cfg = config
        self._replay = obfs_proto.ReplayCache()
        self._decoy_root = (
            Path(config.decoy_dir).resolve() if config.decoy_dir else None
        )
        self._upstream = (
            parse_host_port(config.decoy_upstream) if config.decoy_upstream else None
        )
        self._server: asyncio.AbstractServer | None = None
        self._port: int = config.listen_port
        self._conn_tasks: set[asyncio.Task] = set()
        self._sessions: set[mux.MuxSession] = set()
        self._fallback_count = 0
        self._session_seq = 0
        self._stop_event = asyncio.Event()

    @property
    def port(self) -> int:
        return self._port

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._accept_conn, self._cfg.listen_host, self._cfg.listen_port
        )
        sock = self._server.sockets[0]
        self._port = sock.getsockname()[1]
        logger.info(
            "http-obfs-server 监听 %s:%d (ws_path=%s)",
            self._cfg.listen_host,
            self._port,
            self._cfg.ws_path,
        )

    def request_stop(self) -> None:
        self._stop_event.set()

    async def serve_forever(self) -> None:
        await self.start()
        try:
            await self._stop_event.wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        self._stop_event.set()
        if self._server is not None:
            self._server.close()
            self._server = None
        # 先中止会话与连接处理, 再等待监听器收尾。Python 3.12 起
        # wait_closed() 会等待所有现有连接结束, 若先 await 它, 挂在
        # 隧道会话上的连接永不结束, Ctrl-C 将无法退出。
        for sess in list(self._sessions):
            sess.abort()
        for task in list(self._conn_tasks):
            task.cancel()
        if self._conn_tasks:
            await asyncio.gather(*self._conn_tasks, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()

    def _accept_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.ensure_future(self._handle_conn(reader, writer))
        self._conn_tasks.add(task)
        task.add_done_callback(self._conn_tasks.discard)

    def _try_auth_upgrade(self, req: obfs_proto.HttpRequest) -> tuple[bytes, str] | None:
        if req.method != "GET" or req.path != self._cfg.ws_path:
            return None
        if not _header_has_token(req.headers.get("upgrade"), "websocket"):
            return None
        if not _header_has_token(req.headers.get("connection"), "upgrade"):
            return None
        ws_key = req.headers.get("sec-websocket-key", "").strip()
        if not ws_key or req.headers.get("sec-websocket-version", "").strip() != "13":
            return None
        token = obfs_proto.parse_cookie_value(
            req.headers.get("cookie", ""), self._cfg.cookie_name
        )
        if not token:
            return None
        try:
            client_nonce = obfs_proto.verify_auth_token(
                self._cfg.psk, self._cfg.ws_path, token
            )
        except obfs_proto.AuthError:
            return None
        if not self._replay.check_and_add(client_nonce):
            logger.info("拦截重放握手请求，静默回落")
            return None
        if len(self._sessions) >= self._cfg.max_sessions:
            logger.warning("达到最大会话数 %d，拒绝升级并回落", self._cfg.max_sessions)
            return None
        return client_nonce, ws_key

    async def _handle_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        upgraded = False
        try:
            while True:
                try:
                    req = await obfs_proto.read_http_request(reader)
                except obfs_proto.ObfsProtoError:
                    return
                if req is None:
                    return

                auth_ok = self._try_auth_upgrade(req)
                if auth_ok is not None:
                    upgraded = True
                    client_nonce, ws_key = auth_ok
                    await self._run_ws_session(reader, writer, client_nonce, ws_key)
                    return

                self._fallback_count += 1
                keep_alive = await self._serve_decoy(req, reader, writer)
                if not keep_alive:
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug("连接处理结束: %s", type(exc).__name__)
        finally:
            if not upgraded:
                relay.close_writer(writer)

    async def _run_ws_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_nonce: bytes,
        ws_key: str,
    ) -> None:
        accept = obfs_proto.compute_ws_accept(ws_key)
        writer.write(
            obfs_proto.build_ws_upgrade_response(accept, self._cfg.server_header)
        )
        await writer.drain()

        transport = obfs_proto.WebSocketTransport(reader, writer, is_client=False)
        session = await mux.server_handshake_mux(
            transport,
            self._cfg.psk,
            client_nonce,
            open_handler=self._open_target,
            probe_handler=self._probe_target,
            max_streams=self._cfg.max_streams,
        )
        self._session_seq += 1
        sid = self._session_seq
        self._sessions.add(session)
        logger.info("隧道会话 #%d 已建立 (active=%d)", sid, len(self._sessions))
        session.start()
        try:
            await session.wait_closed()
        finally:
            session.abort()
            self._sessions.discard(session)
            logger.info("隧道会话 #%d 已关闭 (active=%d)", sid, len(self._sessions))

    async def _resolve_and_connect(
        self, host: str, port: int, timeout: float
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if not self._cfg.deny_private:
            return await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        if not infos:
            raise mux.MuxOpenError(socks5.REP_HOST_UNREACHABLE, "no addresses")
        for _fam, _type, _proto, _cname, sockaddr in infos:
            ip = ipaddress.ip_address(sockaddr[0])
            if _is_disallowed_ip(ip):
                raise mux.MuxOpenError(socks5.REP_NOT_ALLOWED, "private target blocked")
        target_ip = infos[0][4][0]
        return await asyncio.wait_for(
            asyncio.open_connection(target_ip, port), timeout=timeout
        )

    async def _open_target(
        self, host: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            return await self._resolve_and_connect(
                host, port, self._cfg.connect_timeout
            )
        except mux.MuxOpenError:
            raise
        except asyncio.TimeoutError as exc:
            raise mux.MuxOpenError(socks5.REP_TTL_EXPIRED, "connect timeout") from exc
        except OSError as exc:
            raise mux.MuxOpenError(_map_os_error(exc), type(exc).__name__) from exc

    async def _probe_target(self, host: str, port: int) -> None:
        try:
            _r, w = await self._resolve_and_connect(
                host, port, self._cfg.probe_timeout
            )
            relay.close_writer(w)
        except mux.MuxOpenError:
            raise
        except asyncio.TimeoutError as exc:
            raise mux.MuxOpenError(socks5.REP_TTL_EXPIRED, "probe timeout") from exc
        except OSError as exc:
            raise mux.MuxOpenError(_map_os_error(exc), type(exc).__name__) from exc

    async def _serve_decoy(
        self,
        req: obfs_proto.HttpRequest,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bool:
        if self._upstream is not None:
            return await self._serve_upstream_decoy(req, reader, writer)
        return await self._serve_static_decoy(req, writer)

    async def _serve_static_decoy(
        self, req: obfs_proto.HttpRequest, writer: asyncio.StreamWriter
    ) -> bool:
        conn_hdr = req.headers.get("connection", "").lower()
        keep_alive = req.version == "HTTP/1.1" and "close" not in conn_hdr
        if req.method not in ("GET", "HEAD"):
            await self._write_http_bytes(
                writer,
                405,
                "Method Not Allowed",
                "text/html; charset=utf-8",
                b"<h1>405 Method Not Allowed</h1>",
                head_only=False,
                keep_alive=False,
            )
            return False

        rel = unquote(req.path).lstrip("/")
        status = 200
        reason = "OK"
        ctype = "text/html; charset=utf-8"
        body = _DEFAULT_404_HTML

        if self._decoy_root is None:
            if rel in ("", "index.html"):
                body = _DEFAULT_INDEX_HTML
            else:
                status, reason = 404, "Not Found"
        else:
            candidate = (self._decoy_root / (rel or "index.html")).resolve()
            if candidate.is_dir():
                candidate = (candidate / "index.html").resolve()
            if candidate.is_relative_to(self._decoy_root) and candidate.is_file():
                body = candidate.read_bytes()
                guessed, _ = mimetypes.guess_type(str(candidate))
                if guessed:
                    ctype = guessed
            else:
                status, reason = 404, "Not Found"

        await self._write_http_bytes(
            writer,
            status,
            reason,
            ctype,
            body,
            head_only=(req.method == "HEAD"),
            keep_alive=keep_alive,
        )
        return keep_alive

    async def _write_http_bytes(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        content_type: str,
        body: bytes,
        *,
        head_only: bool,
        keep_alive: bool,
    ) -> None:
        conn_val = "keep-alive" if keep_alive else "close"
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Server: {self._cfg.server_header}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: {conn_val}\r\n\r\n"
        ).encode("latin-1")
        writer.write(head if head_only else head + body)
        await writer.drain()

    async def _serve_upstream_decoy(
        self,
        req: obfs_proto.HttpRequest,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> bool:
        assert self._upstream is not None
        host, port = self._upstream
        body = b""
        if "content-length" in req.headers:
            try:
                clen = int(req.headers["content-length"])
            except ValueError:
                return False
            if clen < 0 or clen > _MAX_DECOY_REQ_BODY:
                return False
            if clen > 0:
                body = await asyncio.wait_for(
                    client_reader.readexactly(clen), timeout=10.0
                )

        try:
            up_r, up_w = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=5.0
            )
        except OSError:
            await self._write_http_bytes(
                client_writer,
                502,
                "Bad Gateway",
                "text/html; charset=utf-8",
                b"<h1>502 Bad Gateway</h1>",
                head_only=False,
                keep_alive=False,
            )
            return False

        try:
            lines = [f"{req.method} {req.raw_target} HTTP/1.1"]
            for k, v in req.raw_headers:
                if k.lower() == "connection":
                    continue
                lines.append(f"{k}: {v}")
            lines.append("Connection: close")
            lines.append("")
            lines.append("")
            up_w.write("\r\n".join(lines).encode("latin-1") + body)
            await up_w.drain()

            while True:
                chunk = await up_r.read(65536)
                if not chunk:
                    break
                client_writer.write(chunk)
                await client_writer.drain()
        finally:
            relay.close_writer(up_w)
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http-obfs-server",
        description="HTTP 伪装与多路复用混淆代理服务端",
    )
    parser.add_argument(
        "--listen",
        default="127.0.0.1:8080",
        help="监听地址 host:port, 默认 127.0.0.1:8080",
    )
    parser.add_argument("--psk-file", required=True, help="32 字节预共享密钥文件路径")
    parser.add_argument(
        "--ws-path", default="/api/v1/stream", help="WebSocket 升级路径"
    )
    parser.add_argument(
        "--cookie-name",
        default=obfs_proto.DEFAULT_COOKIE_NAME,
        help="鉴权令牌携带的 Cookie 名称",
    )
    parser.add_argument(
        "--server-header", default="nginx", help="HTTP 响应 Server 头伪装值"
    )
    decoy_group = parser.add_mutually_exclusive_group()
    decoy_group.add_argument("--decoy-dir", help="未鉴权访问时返回的静态网站目录")
    decoy_group.add_argument(
        "--decoy-upstream", help="未鉴权访问时透传的诱饵 HTTP 上游 host:port"
    )
    parser.add_argument(
        "--deny-private",
        action="store_true",
        help="拒绝向回环/私有/链路本地地址发起出站连接",
    )
    parser.add_argument("--max-sessions", type=int, default=64, help="最大并发隧道会话数")
    parser.add_argument(
        "--max-streams",
        type=int,
        default=mux.DEFAULT_MAX_STREAMS,
        help="单会话最大并发子流数",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="输出更详细日志")
    return parser


async def amain(args) -> int:
    host, port = parse_host_port(args.listen)
    psk = obfs_proto.load_psk(args.psk_file)
    if args.decoy_upstream:
        parse_host_port(args.decoy_upstream)
    cfg = ServerConfig(
        listen_host=host,
        listen_port=port,
        psk=psk,
        ws_path=args.ws_path,
        cookie_name=args.cookie_name,
        server_header=args.server_header,
        decoy_dir=args.decoy_dir,
        decoy_upstream=args.decoy_upstream,
        deny_private=args.deny_private,
        max_sessions=args.max_sessions,
        max_streams=args.max_streams,
    )
    srv = ObfsServer(cfg)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, srv.request_stop)
        except NotImplementedError:
            pass
    try:
        await srv.serve_forever()
    except OSError as exc:
        logger.error("无法启动服务 %s:%d: %s", host, port, exc)
        return 2
    return 0


def main(argv=None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    args = build_parser().parse_args(argv)
    if args.verbose:
        logging.getLogger("ssh_socks5d").setLevel(logging.DEBUG)
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        return 0
    except (obfs_proto.ObfsProtoError, argparse.ArgumentTypeError) as exc:
        logger.error("配置错误: %s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
