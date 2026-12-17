"""http-obfs 端到端集成与 CLI 向后兼容性测试。"""

from __future__ import annotations

import asyncio
import socket

import pytest

from ssh_socks5d import cli, obfs_proto, obfs_server
from ssh_socks5d.manager import ConnectionManager, ProbeTarget, Timings

FAST_TIMINGS = Timings(
    login_timeout=1.0,
    connect_timeout=1.0,
    probe_timeout=0.2,
    probe_interval=0.2,
    recheck_step=0.06,
    close_grace=0.2,
    queue_capacity=8,
    queue_wait=3.0,
    login_backoffs=(0.05,),
    stable_reset=60.0,
    retire_failure_threshold=3,
    retire_check_interval=0.05,
)


async def _wait_until(predicate, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not predicate():
        assert loop.time() < end, "condition not met in time"
        await asyncio.sleep(0.02)


async def _start_echo_and_probe():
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
    return srv, srv.sockets[0].getsockname()[1]


async def _start_nginx_like_proxy(upstream_host: str, upstream_port: int):
    """模拟 Nginx 反向代理: 改写 Host 头、附加 X-Forwarded-For 并双向透传升级后的字节流."""

    async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
            try:
                dst.write_eof()
            except Exception:
                pass
        except Exception:
            pass

    async def handle(cli_r: asyncio.StreamReader, cli_w: asyncio.StreamWriter):
        up_w = None
        try:
            req = await obfs_proto.read_http_request(cli_r)
            if req is None:
                return
            up_r, up_w = await asyncio.open_connection(upstream_host, upstream_port)
            lines = [f"{req.method} {req.raw_target} HTTP/1.1"]
            for k, v in req.raw_headers:
                if k.lower() == "host":
                    lines.append("Host: internal-upstream.local:8080")
                else:
                    lines.append(f"{k}: {v}")
            lines.append("X-Forwarded-For: 203.0.113.10")
            lines.append("")
            lines.append("")
            up_w.write("\r\n".join(lines).encode("latin-1"))
            await up_w.drain()
            await asyncio.gather(pipe(cli_r, up_w), pipe(up_r, cli_w))
        finally:
            cli_w.close()
            if up_w is not None:
                up_w.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _socks5_connect_and_echo(
    socks_port: int, target_host: str, target_port: int, payload: bytes
) -> tuple[int, bytes]:
    r, w = await asyncio.open_connection("127.0.0.1", socks_port)
    try:
        w.write(b"\x05\x01\x00")
        await w.drain()
        assert await r.readexactly(2) == b"\x05\x00"

        encoded = obfs_proto.encode_target(target_host, target_port)
        w.write(b"\x05\x01\x00" + encoded)
        await w.drain()
        resp = await r.readexactly(10)
        rep = resp[1]
        if rep != 0x00:
            return rep, b""
        w.write(payload)
        await w.drain()
        w.write_eof()
        got = bytearray()
        while True:
            chunk = await r.read(4096)
            if not chunk:
                break
            got.extend(chunk)
        return rep, bytes(got)
    finally:
        w.close()


def test_cli_backward_compatibility_and_obfs_args(tmp_path):
    # 1. 原有 SSH CLI 形式必须继续解析成功
    parser = cli.build_parser()
    args_ssh = parser.parse_args(["myserver", "--probe", "127.0.0.1:443"])
    assert args_ssh.transport == "ssh"
    assert args_ssh.alias == "myserver"

    # ssh 模式缺少 alias 必须报错退出码 2
    with pytest.raises(SystemExit) as exc:
        cli.validate_args(parser, parser.parse_args(["--probe", "127.0.0.1:443"]))
    assert exc.value.code == 2

    # 2. http-obfs 模式无需 alias，但必须提供 --server 和 --psk-file
    psk_file = tmp_path / "psk"
    psk_file.write_text(bytes(range(32)).hex(), encoding="utf-8")
    args_obfs = parser.parse_args(
        [
            "--transport",
            "http-obfs",
            "--server",
            "http://example.com:80/api/v1/stream",
            "--psk-file",
            str(psk_file),
            "--probe",
            "127.0.0.1:443",
        ]
    )
    cli.validate_args(parser, args_obfs)
    cfg = cli.build_obfs_config(args_obfs)
    assert cfg.connect_host == "example.com"
    assert cfg.connect_port == 80
    assert cfg.ws_path == "/api/v1/stream"
    assert cfg.host_header == "example.com:80"


@pytest.mark.asyncio
async def test_obfs_e2e_through_nginx_like_proxy_and_rebuild(tmp_path):
    echo_srv, echo_port = await _start_echo_and_probe()
    psk = bytes(range(32))

    srv_cfg = obfs_server.ServerConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        psk=psk,
        ws_path="/api/v1/stream",
    )
    srv = obfs_server.ObfsServer(srv_cfg)
    await srv.start()
    nginx_srv, nginx_port = await _start_nginx_like_proxy("127.0.0.1", srv.port)

    client_cfg = obfs_proto.ObfsClientConfig(
        connect_host="127.0.0.1",
        connect_port=nginx_port,
        ws_path="/api/v1/stream",
        host_header="cdn.example.com",
        psk=psk,
        ping_interval=0.0,
    )
    manager = ConnectionManager(
        client_cfg,
        None,
        [ProbeTarget("127.0.0.1", echo_port)],
        timings=FAST_TIMINGS,
    )
    listener = await asyncio.start_server(manager.handle_client, "127.0.0.1", 0)
    socks_port = listener.sockets[0].getsockname()[1]
    run_task = asyncio.create_task(manager.run())

    try:
        await _wait_until(lambda: manager.state == "NORMAL")

        # 1. 通过模拟 Nginx 反代走 SOCKS5 完整收发
        rep, got = await _socks5_connect_and_echo(
            socks_port, "localhost", echo_port, b"e2e-via-nginx-obfs"
        )
        assert rep == 0x00
        assert got == b"e2e-via-nginx-obfs"

        # 2. 目标拒绝连接应返回 SOCKS5 拒绝码 0x05
        # bind 后立即 close 的端口在本机 WSL2 网络栈下 connect 仍可能成功,
        # 改用 bind 但不 listen 的端口, 保证 connect 稳定得到 ECONNREFUSED。
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.bind(("127.0.0.1", 0))
        closed_port = holder.getsockname()[1]
        try:
            rep_err, _ = await _socks5_connect_and_echo(
                socks_port, "127.0.0.1", closed_port, b"x"
            )
        finally:
            holder.close()
        assert rep_err == 0x05

        # 3. 主动踢掉服务端所有会话后，ConnectionManager 应自愈重连至新 conn #2
        assert manager._conn_id == 1
        for sess in list(srv._sessions):
            sess.abort()
        await _wait_until(
            lambda: manager._conn_id >= 2 and manager.state == "NORMAL"
        )

        rep2, got2 = await _socks5_connect_and_echo(
            socks_port, "127.0.0.1", echo_port, b"after-rebuild"
        )
        assert rep2 == 0x00
        assert got2 == b"after-rebuild"
    finally:
        manager.request_stop()
        listener.close()
        await listener.wait_closed()
        await asyncio.wait_for(run_task, timeout=3.0)
        nginx_srv.close()
        await nginx_srv.wait_closed()
        await srv.stop()
        echo_srv.close()
        await echo_srv.wait_closed()
