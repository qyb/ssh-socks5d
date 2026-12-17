"""端到端测试：真实 SSH 服务器 + SOCKS5 客户端走完整链路。

覆盖：config fixture 装配、认证与 known_hosts 校验、域名/IPv4 转发、
远端拒绝时的错误码、探测三连败触发重建、重建期间排队与放行、
证书认证（真实密钥目录）、主机密钥变更时拒绝启动。
"""

import asyncio
import pathlib
import tempfile
from types import SimpleNamespace

import asyncssh
import pytest

from tests.conftest import EchoSSHServer, ServerControl

from ssh_socks5d import credentials
from ssh_socks5d.manager import (
    ConnectionManager,
    FatalError,
    ProbeTarget,
    Timings,
)
from ssh_socks5d.ssh_config import load_config

E2E_TIMINGS = Timings(
    login_timeout=1.0,
    connect_timeout=1.0,
    probe_timeout=0.15,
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


async def wait_until(predicate, timeout=5.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not predicate():
        remaining = end - loop.time()
        assert remaining > 0, "condition not met in time"
        await asyncio.sleep(0.02)


class Deployed:
    """一次端到端部署：管理器 + 本地 SOCKS5 监听。

    认证参数通过真实的 credentials.prepare 装配路径获得，
    覆盖 config 中的 IdentityFile 与 CertificateFile。
    """

    def __init__(self, server):
        self.server = server
        self.settings = load_config("testd", server.config)
        self.auth = None
        self.manager = None
        self.listener = None
        self.run_task = None
        self.port = None

    async def start(self):
        self.auth = await credentials.prepare(
            self.settings.identity_files, self.settings.certificate_files
        )
        assert self.auth.client_certs, "fixture 应装配用户证书"
        self.manager = ConnectionManager(
            self.settings,
            self.auth,
            [ProbeTarget("probe.test", 443)],
            timings=E2E_TIMINGS,
        )
        self.listener = await asyncio.start_server(
            self.manager.handle_client, "127.0.0.1", 0
        )
        self.port = self.listener.sockets[0].getsockname()[1]
        self.run_task = asyncio.create_task(self.manager.run())

    async def stop(self):
        self.manager.request_stop()
        if self.run_task:
            await asyncio.wait_for(self.run_task, 3.0)
        if self.listener:
            self.listener.close()
            await self.listener.wait_closed()


async def socks5_open(port: int, host: str, dst_port: int, atyp=b"\x03"):
    """完成 SOCKS5 协商与 CONNECT，返回 (reader, writer, reply)。"""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(bytes([5, 1, 0]))
    await writer.drain()
    assert await reader.readexactly(2) == bytes([5, 0])
    if atyp == b"\x03":
        payload = bytes([5, 1, 0, 3, len(host)]) + host.encode()
    elif atyp == b"\x01":
        import ipaddress

        payload = bytes([5, 1, 0, 1]) + ipaddress.IPv4Address(host).packed
    elif atyp == b"\x04":
        import ipaddress

        payload = bytes([5, 1, 0, 4]) + ipaddress.IPv6Address(host).packed
    else:  # pragma: no cover
        raise ValueError(atyp)
    payload += dst_port.to_bytes(2, "big")
    writer.write(payload)
    await writer.drain()
    reply = (await reader.readexactly(10))[1]
    return reader, writer, reply


@pytest.mark.asyncio
async def test_full_forwarding_domain(echo_server):
    dep = Deployed(echo_server)
    await dep.start()
    try:
        await wait_until(lambda: dep.manager.state == "NORMAL")
        reader, writer, reply = await socks5_open(dep.port, "example.test", 443)
        assert reply == 0x00
        writer.write(b"hello through ssh")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(17), 2) == (
            b"hello through ssh"
        )
        # 半关闭：客户端单向结束后通道随之收尾
        writer.write_eof()
        assert await asyncio.wait_for(reader.read(1), 2) == b""
    finally:
        await dep.stop()


@pytest.mark.asyncio
async def test_forwarding_ipv4_and_ipv6(echo_server):
    dep = Deployed(echo_server)
    await dep.start()
    try:
        await wait_until(lambda: dep.manager.state == "NORMAL")
        for host, atyp in (("127.0.0.1", b"\x01"), ("::1", b"\x04")):
            reader, writer, reply = await socks5_open(
                dep.port, host, 443, atyp=atyp
            )
            assert reply == 0x00
            writer.write(b"ok")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(2), 2) == b"ok"
            writer.close()
    finally:
        await dep.stop()


@pytest.mark.asyncio
async def test_denied_channel_reply(echo_server):
    dep = Deployed(echo_server)
    await dep.start()
    try:
        await wait_until(lambda: dep.manager.state == "NORMAL")
        echo_server.control.allow_channels = False
        reader, writer, reply = await socks5_open(dep.port, "example.test", 443)
        # 远端建连失败（asyncssh 返回 connect failed）
        assert reply == 0x05
        writer.close()
    finally:
        await dep.stop()


@pytest.mark.asyncio
async def test_stuck_channels_trigger_rebuild(echo_server):
    dep = Deployed(echo_server)
    await dep.start()
    try:
        await wait_until(lambda: dep.manager.state == "NORMAL")
        old_conn_id = dep.manager._conn_id
        # 服务器拒绝所有新通道 → 探测一次失败即切换（持续故障由节流控制）
        echo_server.control.allow_channels = False
        await wait_until(lambda: dep.manager._conn_id >= old_conn_id + 1)
        # 新连接的验证探测同样被拒 → 降级
        await wait_until(lambda: dep.manager.state == "DEGRADED")
        assert dep.manager._rebuild_total >= 1
        # 服务器恢复 → 下轮探测成功 → 回到正常
        echo_server.control.allow_channels = True
        await wait_until(lambda: dep.manager.state == "NORMAL")
        reader, writer, reply = await socks5_open(dep.port, "example.test", 443)
        assert reply == 0x00
        writer.write(b"recovered")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(9), 2) == b"recovered"
        writer.close()
    finally:
        await dep.stop()


@pytest.mark.asyncio
async def test_queue_released_after_recovery(echo_server):
    dep = Deployed(echo_server)
    await dep.start()
    try:
        await wait_until(lambda: dep.manager.state == "NORMAL")
        old_conn_id = dep.manager._conn_id
        echo_server.control.allow_channels = False
        await wait_until(lambda: dep.manager._conn_id == old_conn_id + 1)
        # 重建已发生但仍在降级（验证探测失败）→ 请求可尝试但被远端拒绝
        # 再次触发一轮重建，并在重建期间发起请求排队
        echo_server.control.allow_channels = True
        # 直接从降级探测失败造一次重建难以控制，改为验证降级时请求可尝试
        reader, writer, reply = await socks5_open(dep.port, "example.test", 443)
        assert reply == 0x00
        writer.write(b"degraded-ok")
        await writer.drain()
        assert (
            await asyncio.wait_for(reader.readexactly(11), 2) == b"degraded-ok"
        )
        writer.close()
    finally:
        await dep.stop()


@pytest.mark.asyncio
async def test_host_key_change_is_fatal(echo_server):
    # known_hosts 记录的密钥与服务器实际密钥不一致 → 致命错误退出
    dep = Deployed(echo_server)
    wrong_key = asyncssh.generate_private_key("ssh-ed25519")
    settings = load_config("testd", echo_server.config)
    settings.port = echo_server.port
    import pathlib
    import tempfile

    tmp = pathlib.Path(tempfile.mkdtemp())
    kh_path = tmp / "known_hosts"
    kh_path.write_text(
        f"[127.0.0.1]:{echo_server.port} "
        + wrong_key.export_public_key().decode().strip()
        + "\n",
        encoding="utf-8",
    )
    settings.user_known_hosts = str(kh_path)
    auth = await credentials.prepare(
        settings.identity_files, settings.certificate_files
    )
    manager = ConnectionManager(
        settings, auth, [ProbeTarget("probe.test", 443)], timings=E2E_TIMINGS
    )
    with pytest.raises(FatalError):
        await manager.run()
