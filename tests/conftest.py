"""e2e 测试共享设施：本地 SSH 服务器与 config fixture。

尽量模拟真实环境：客户端目录包含私钥、公钥与 CA 签发的用户证书
（``id_ed25519_test`` / ``id_ed25519_test.pub`` /
``id_ed25519_test-cert.pub``），服务器 authorized_keys 通过
``cert-authority`` 信任 CA，known_hosts 校验服务器主机密钥，
SSH 配置按 ``HostName``/``Port``/``User``/``IdentityFile``/
``CertificateFile``/``UserKnownHostsFile`` 完整装配。
"""

import asyncio
from types import SimpleNamespace

import asyncssh
from asyncssh.stream import SSHTCPStreamSession
import pytest_asyncio


async def _echo(reader, writer):
    """把收到的字节原样回显，EOF 后关闭。"""
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:  # noqa: BLE001
        pass
    finally:
        writer.close()


class EchoSession(SSHTCPStreamSession):
    """SSH direct-tcpip 通道的回显会话。"""

    def __init__(self) -> None:
        super().__init__(_echo)


class ServerControl:
    """测试开关：允许通道打开与否。"""

    def __init__(self) -> None:
        self.allow_channels = True


class EchoSSHServer(asyncssh.SSHServer):
    def __init__(self, control: ServerControl) -> None:
        self._control = control

    def connection_requested(
        self, dest_host, dest_port, orig_host, orig_port
    ):
        if not self._control.allow_channels:
            return False
        return EchoSession()


@pytest_asyncio.fixture
async def echo_server(tmp_path):
    """启动本地 SSH 服务器并生成配套的客户端密钥目录与 config fixture。"""
    control = ServerControl()
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    ca_key = asyncssh.generate_private_key("ssh-ed25519")
    user_key = asyncssh.generate_private_key("ssh-ed25519")
    user_cert = ca_key.generate_user_certificate(
        user_key, "ssh-socks5d-e2e", principals=["testuser"]
    )

    # 服务器信任 CA 签发的用户证书
    ak_path = tmp_path / "authorized_keys"
    ak_path.write_text(
        "cert-authority " + ca_key.export_public_key().decode().strip() + "\n",
        encoding="utf-8",
    )

    server = await asyncssh.create_server(
        lambda: EchoSSHServer(control),
        host="127.0.0.1",
        port=0,
        server_host_keys=[host_key],
        authorized_client_keys=str(ak_path),
    )
    port = server.get_port()

    kh_path = tmp_path / "known_hosts"
    kh_path.write_text(
        f"[127.0.0.1]:{port} "
        + host_key.export_public_key().decode().strip()
        + "\n",
        encoding="utf-8",
    )

    # 模拟真实的 ~/.ssh 密钥目录：私钥 + .pub + -cert.pub
    key_path = tmp_path / "id_ed25519_test"
    key_path.write_bytes(user_key.export_private_key())
    pub_path = tmp_path / "id_ed25519_test.pub"
    pub_path.write_bytes(user_key.export_public_key())
    cert_path = tmp_path / "id_ed25519_test-cert.pub"
    cert_path.write_bytes(user_cert.export_certificate())

    config_path = tmp_path / "ssh_config"
    config_path.write_text(
        f"Host testd\n"
        f"  HostName 127.0.0.1\n"
        f"  Port {port}\n"
        f"  User testuser\n"
        f"  IdentityFile {key_path}\n"
        f"  CertificateFile {cert_path}\n"
        f"  UserKnownHostsFile {kh_path}\n",
        encoding="utf-8",
    )

    yield SimpleNamespace(
        control=control,
        port=port,
        config=str(config_path),
        host_key=host_key,
        user_key=user_key,
        ca_key=ca_key,
        user_cert=user_cert,
        key_path=key_path,
        pub_path=pub_path,
        cert_path=cert_path,
        tmp_path=tmp_path,
    )

    server.close()
    await server.wait_closed()
