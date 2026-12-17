"""认证凭据准备的单元测试：加密私钥解锁路径。"""

import asyncssh
import pytest

from ssh_socks5d import credentials
from ssh_socks5d.credentials import AuthOptions, CredentialsError, prepare


@pytest.fixture
def keypair(tmp_path):
    """生成未加密与加密（口令 secret）两份私钥文件。"""
    key = asyncssh.generate_private_key("ssh-ed25519")
    plain = tmp_path / "id_plain"
    plain.write_bytes(key.export_private_key())
    encrypted = tmp_path / "id_encrypted"
    encrypted.write_bytes(key.export_private_key(passphrase="secret"))
    return key, plain, encrypted


def test_plain_key_loads_without_passphrase(keypair):
    _key, plain, _enc = keypair
    keys, prompted = credentials._load_identity_files([str(plain)])
    assert keys and not prompted


def test_encrypted_key_unlocked_with_passphrase(keypair, monkeypatch):
    _key, _plain, enc = keypair
    monkeypatch.setattr(credentials.getpass, "getpass", lambda _p: "secret")
    keys, prompted = credentials._load_identity_files([str(enc)])
    assert keys and prompted


def test_encrypted_key_wrong_passphrase_exits(keypair, monkeypatch):
    _key, _plain, enc = keypair
    monkeypatch.setattr(credentials.getpass, "getpass", lambda _p: "bad")
    with pytest.raises(CredentialsError):
        credentials._load_identity_files([str(enc)])


def test_passphrase_prompt_cancelled_exits(keypair, monkeypatch):
    _key, _plain, enc = keypair

    def raise_eof(_p):
        raise EOFError

    monkeypatch.setattr(credentials.getpass, "getpass", raise_eof)
    with pytest.raises(CredentialsError):
        credentials._load_identity_files([str(enc)])


def test_passphrase_prompted_once_for_multiple_files(keypair, tmp_path):
    key, _plain, enc = keypair
    second = tmp_path / "id_second"
    second.write_bytes(key.export_private_key(passphrase="secret"))
    prompts = []

    def fake_prompt(_p):
        prompts.append(_p)
        return "secret"

    import getpass as getpass_mod

    original = credentials.getpass.getpass
    credentials.getpass.getpass = fake_prompt
    try:
        keys, prompted = credentials._load_identity_files(
            [str(enc), str(second)]
        )
    finally:
        credentials.getpass.getpass = original
    assert len(keys) >= 2
    assert prompted
    assert len(prompts) == 1  # 只提示一次口令


@pytest.mark.asyncio
async def test_prepare_file_mode(keypair, monkeypatch):
    key, plain, _enc = keypair
    monkeypatch.setattr(credentials, "_agent_socket", lambda: None)
    auth = await prepare([str(plain)], [])
    assert auth.client_keys
    assert isinstance(auth.client_keys[0], asyncssh.SSHKey)
    assert auth.agent_path == ""
