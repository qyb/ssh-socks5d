"""启动阶段准备一次性的 SSH 认证参数。

优先使用 ssh-agent 中已有的身份，此时不读取任何私钥文件。需要直接
读取加密私钥时，用 getpass 从终端无回显读取一次口令解锁。口令不写入
命令行、环境变量、配置或日志；退出时随密钥对象一起由 GC 释放。
"""

from __future__ import annotations

import getpass
import os
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh

# 无显式配置时按 OpenSSH 顺序尝试的默认私钥文件。
DEFAULT_IDENTITY_FILES = ("id_ed25519", "id_ecdsa", "id_rsa")


class CredentialsError(Exception):
    """认证参数无法准备，应报告原因并退出。"""


@dataclass
class AuthOptions:
    """交给 asyncssh.connect() 的认证参数。

    agent 模式下 client_keys 为空列表（asyncssh 会尝试默认未加密文件
    并使用 agent）；文件模式下 agent_path 为空字符串以禁用 agent。
    """

    client_keys: list = field(default_factory=list)
    client_certs: list = field(default_factory=list)
    agent_path: str = ""


def _agent_socket() -> str | None:
    return os.environ.get("SSH_AUTH_SOCK") or None


async def _agent_has_keys(sock: str) -> bool:
    try:
        async with asyncssh.SSHAgentClient(sock) as agent:
            keys = await agent.get_keys()
            return bool(keys)
    except (OSError, ValueError, asyncssh.Error):
        return False


def _default_identity_candidates() -> list[str]:
    home_ssh = Path("~/.ssh").expanduser()
    return [str(home_ssh / name) for name in DEFAULT_IDENTITY_FILES
            if (home_ssh / name).is_file()]


def _unlock_private_key(path: str, passphrase: str | None) -> tuple:
    """读取私钥，区分需要口令与口令错误。

    返回 (keys, needs_passphrase)：加密私钥在无口令时 needs_passphrase
    为 True；口令错误直接报错退出（避免与文件损坏混淆）。
    """
    try:
        keys = asyncssh.read_private_key_list(path, passphrase=passphrase)
    except asyncssh.KeyImportError as exc:
        if "Passphrase must be specified" in str(exc):
            return (), True
        raise CredentialsError(f"无法读取私钥 {path}: {exc}") from exc
    except asyncssh.KeyEncryptionError as exc:
        raise CredentialsError(f"私钥口令不正确: {path}") from exc
    except (OSError, ValueError) as exc:
        raise CredentialsError(f"无法读取私钥 {path}: {exc}") from exc
    return keys, False


def _load_identity_files(paths: list[str]) -> tuple[list, bool]:
    """加载私钥文件。第一次遇到加密私钥时提示口令一次，之后复用。"""
    keys: list = []
    passphrase: str | None = None
    for path in paths:
        got, needs_passphrase = _unlock_private_key(path, passphrase)
        if got:
            keys.extend(got)
            continue
        if not needs_passphrase:
            # _unlock_private_key 对不可恢复的问题已抛 CredentialsError
            raise CredentialsError(f"未能从 {path} 加载私钥")
        try:
            passphrase = getpass.getpass(f"Enter passphrase for {path}: ")
        except (EOFError, KeyboardInterrupt) as exc:
            raise CredentialsError("已取消输入私钥口令") from exc
        got, _ = _unlock_private_key(path, passphrase)
        if not got:
            raise CredentialsError(f"私钥口令不正确: {path}")
        keys.extend(got)
    return keys, passphrase is not None


def _load_certificates(paths: list[str]) -> list:
    certs = []
    for path in paths:
        try:
            certs.append(asyncssh.read_certificate(path))
        except (OSError, asyncssh.KeyImportError, ValueError) as exc:
            raise CredentialsError(f"无法读取证书 {path}: {exc}") from exc
    return certs


async def prepare(
    identity_files: list[str],
    certificate_files: list[str],
) -> AuthOptions:
    """按优先级准备认证参数：agent 中可用身份优先于本地文件。

    配置了证书时强制文件模式：证书必须与私钥配对加载，agent 中的
    身份无法附带配置的证书。
    """
    certs = _load_certificates(certificate_files)

    sock = _agent_socket()
    if not certs and sock is not None and await _agent_has_keys(sock):
        # agent 模式：不读取本地私钥，口令永不需要。
        return AuthOptions(client_keys=[], client_certs=certs, agent_path=sock)

    paths = identity_files or _default_identity_candidates()
    if not paths:
        raise CredentialsError(
            "ssh-agent 不可用且未找到本地私钥，"
            "请通过配置或 --identity 指定密钥文件"
        )

    keys, _ = _load_identity_files(paths)
    if not keys:
        raise CredentialsError("未能从指定文件加载任何私钥")
    return AuthOptions(client_keys=list(keys), client_certs=certs, agent_path="")
