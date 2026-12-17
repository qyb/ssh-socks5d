"""obfs_server 伪装回落, 抗重放, 升级与出站转发单元测试。"""

from __future__ import annotations

import asyncio

import pytest

from ssh_socks5d import mux, obfs_proto, obfs_server


async def _start_decoy_upstream():
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        req = await obfs_proto.read_http_request(reader)
        if req is None:
            writer.close()
            return
        body = f"upstream-decoy:{req.method}:{req.path}".encode()
        resp = (
            "HTTP/1.1 200 OK\r\n"
            "Server: apache-decoy\r\n"
            "Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1") + body
        writer.write(resp)
        await writer.drain()
        writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    return srv, port


async def _start_echo_target():
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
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
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    return srv, port


async def _http_raw_request(host: str, port: int, raw: bytes) -> tuple[int, dict[str, str], bytes]:
    r, w = await asyncio.open_connection(host, port)
    try:
        w.write(raw)
        await w.drain()
        status, _reason, headers = await obfs_proto.read_http_response_head(r)
        clen = int(headers.get("content-length", "0"))
        body = await r.readexactly(clen) if clen else await r.read()
        return status, headers, body
    finally:
        w.close()


@pytest.mark.asyncio
async def test_server_silent_fallback_static_decoy_and_replay_block(tmp_path):
    decoy_dir = tmp_path / "www"
    decoy_dir.mkdir()
    (decoy_dir / "index.html").write_text("<h1>Normal Site</h1>", encoding="utf-8")

    psk = bytes(range(32))
    psk_file = tmp_path / "psk"
    psk_file.write_text(psk.hex(), encoding="utf-8")

    cfg = obfs_server.ServerConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        psk=psk,
        ws_path="/api/v1/stream",
        decoy_dir=str(decoy_dir),
    )
    srv = obfs_server.ObfsServer(cfg)
    await srv.start()
    try:
        # 1. 普通 GET / 返回静态伪装页
        status, headers, body = await _http_raw_request(
            "127.0.0.1",
            srv.port,
            b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        assert status == 200
        assert b"Normal Site" in body
        assert headers.get("server") == "nginx"

        # 2. 对 ws_path 发起未携带合法 Cookie 的 Upgrade 请求 -> 静默 404，无 401/403/WS 头
        bad_req, _ = obfs_proto.build_ws_upgrade_request(
            "example.com", "/api/v1/stream", "_session", "invalid-token"
        )
        status2, headers2, _ = await _http_raw_request("127.0.0.1", srv.port, bad_req)
        assert status2 == 404
        assert "sec-websocket-accept" not in headers2

        # 3. 合法升级请求成功，但原样重放同一握手包必须静默回落 404
        token, client_nonce = obfs_proto.make_auth_token(psk, "/api/v1/stream")
        good_req, expected_accept = obfs_proto.build_ws_upgrade_request(
            "example.com", "/api/v1/stream", "_session", token
        )

        r, w = await asyncio.open_connection("127.0.0.1", srv.port)
        w.write(good_req)
        await w.drain()
        st_ok, _rsn, hdr_ok = await obfs_proto.read_http_response_head(r)
        assert st_ok == 101
        assert hdr_ok["sec-websocket-accept"] == expected_accept
        ws = obfs_proto.WebSocketTransport(r, w, is_client=True)
        cli_mux = await mux.client_handshake_mux(ws, psk, client_nonce, ping_interval=0.0)
        cli_mux.start()

        # 原样重放 good_req 必须被 ReplayCache 拦截并静默返回 404
        st_rep, hdr_rep, _ = await _http_raw_request("127.0.0.1", srv.port, good_req)
        assert st_rep == 404
        assert "sec-websocket-accept" not in hdr_rep

        cli_mux.close()
        await cli_mux.wait_closed()
    finally:
        await srv.stop()


@pytest.mark.asyncio
async def test_server_upstream_decoy_and_outbound_relay_and_deny_private(tmp_path):
    decoy_srv, decoy_port = await _start_decoy_upstream()
    echo_srv, echo_port = await _start_echo_target()
    psk = bytes(range(32))

    cfg = obfs_server.ServerConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        psk=psk,
        ws_path="/ws",
        decoy_upstream=f"127.0.0.1:{decoy_port}",
        deny_private=True,
    )
    srv = obfs_server.ObfsServer(cfg)
    await srv.start()
    try:
        # 未鉴权请求透传到诱饵上游
        st, hdr, body = await _http_raw_request(
            "127.0.0.1",
            srv.port,
            b"GET /hello HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n",
        )
        assert st == 200
        assert hdr.get("server") == "apache-decoy"
        assert body == b"upstream-decoy:GET:/hello"

        # 鉴权隧道建立，且 deny_private=True 时拒绝访问 127.0.0.1
        token, client_nonce = obfs_proto.make_auth_token(psk, "/ws")
        req, _ = obfs_proto.build_ws_upgrade_request(
            "site.test", "/ws", "_session", token
        )
        r, w = await asyncio.open_connection("127.0.0.1", srv.port)
        w.write(req)
        await w.drain()
        st_ok, _, _ = await obfs_proto.read_http_response_head(r)
        assert st_ok == 101
        ws = obfs_proto.WebSocketTransport(r, w, is_client=True)
        cli_mux = await mux.client_handshake_mux(ws, psk, client_nonce, ping_interval=0.0)
        cli_mux.start()

        with pytest.raises(mux.MuxOpenError) as exc_info:
            await cli_mux.open_connection("127.0.0.1", echo_port)
        assert exc_info.value.reply == 0x02  # REP_NOT_ALLOWED

        # 关闭 deny_private 后可正常转发
        cfg.deny_private = False
        sr, sw = await cli_mux.open_connection("127.0.0.1", echo_port)
        sw.write(b"ping-obfs")
        await sw.drain()
        sw.write_eof()
        assert await sr.read(1024) == b"ping-obfs"
        assert await sr.read(1024) == b""
        sw.close()

        cli_mux.close()
        await cli_mux.wait_closed()
    finally:
        await srv.stop()
        decoy_srv.close()
        echo_srv.close()
        await asyncio.gather(decoy_srv.wait_closed(), echo_srv.wait_closed())


@pytest.mark.asyncio
async def test_server_stop_returns_with_active_tunnel_session():
    """有活跃隧道会话时 Ctrl-C 路径 (stop) 必须及时返回, 不得挂死."""
    psk = bytes(range(32))
    cfg = obfs_server.ServerConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        psk=psk,
        ws_path="/ws",
    )
    srv = obfs_server.ObfsServer(cfg)
    await srv.start()
    try:
        token, client_nonce = obfs_proto.make_auth_token(psk, "/ws")
        req, _ = obfs_proto.build_ws_upgrade_request("srv.test", "/ws", "_session", token)
        r, w = await asyncio.open_connection("127.0.0.1", srv.port)
        w.write(req)
        await w.drain()
        st_ok, _, _ = await obfs_proto.read_http_response_head(r)
        assert st_ok == 101
        ws = obfs_proto.WebSocketTransport(r, w, is_client=True)
        cli_mux = await mux.client_handshake_mux(ws, psk, client_nonce, ping_interval=0.0)
        cli_mux.start()
        await asyncio.sleep(0.05)  # 服务端登记隧道会话

        srv.request_stop()
        await asyncio.wait_for(srv.stop(), timeout=2.0)

        cli_mux.close()
        await cli_mux.wait_closed()
    finally:
        await asyncio.wait_for(srv.stop(), timeout=2.0)
