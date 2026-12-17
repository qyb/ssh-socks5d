"""解析 ~/.ssh/config 并加载直连所需的设置。

首版按直连设计：依赖跳板或外部代理命令的配置超出范围，检测到
ProxyCommand / ProxyJump 时明确报错，避免悄悄改走直连。
"""

from __future__ import annotations

import fnmatch
import shlex
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(Exception):
    """配置无法按直连语义使用。"""


@dataclass
class SSHSettings:
    """一次登录所需的连接参数。

    基础项在未配置时为 None，由 load_config 填充默认值；
    这样解析阶段才能正确实现“先出现的值优先”。
    """

    hostname: str | None = None
    user: str | None = None
    port: int | None = None
    identity_files: list[str] = field(default_factory=list)
    certificate_files: list[str] = field(default_factory=list)
    keepalive_interval: int | None = None
    keepalive_count_max: int | None = None
    user_known_hosts: str | None = None


_SET_OPTIONS = {
    "hostname": "hostname",
    "user": "user",
    "port": "port",
    "serveraliveinterval": "keepalive_interval",
    "serveralivecountmax": "keepalive_count_max",
    "userknownhostsfile": "user_known_hosts",
}
_APPEND_OPTIONS = {
    "identityfile": "identity_files",
    "certificatefile": "certificate_files",
}
_PROXY_OPTIONS = {"proxycommand", "proxyjump"}
_UNSUPPORTED_REPORT = {"match": "Match 块"}
_INT_LIMITS = {"port": (1, 65535), "serveraliveinterval": (0, 86400),
               "serveralivecountmax": (1, 128)}


def _host_matches(patterns: list[str], alias: str) -> bool:
    """按 OpenSSH 语义匹配 Host 通配模式（含 ! 否定，大小写不敏感）。"""
    lowered = alias.lower()
    positive = False
    for pattern in patterns:
        p = pattern.lower()
        negated = p.startswith("!")
        if negated:
            p = p[1:]
        if fnmatch.fnmatchcase(lowered, p):
            if negated:
                return False
            positive = True
    return positive


def _expand(path: str) -> str:
    if path.startswith("~"):
        return str(Path(path).expanduser())
    return path


def _split_line(line: str) -> tuple[str, list[str]]:
    """把一行拆成 (keyword, args)，支持 ``Option = value`` 形式。"""
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError as exc:
        raise ConfigError(f"无法解析配置行: {exc}") from exc
    if not tokens:
        raise ConfigError("空配置行")
    keyword = tokens[0]
    args = tokens[1:]
    if "=" in keyword:
        keyword, _, first = keyword.partition("=")
        if first:
            args = [first, *args]
    if args and args[0] == "=":
        args = args[1:]
    elif args and args[0].startswith("="):
        args = [args[0][1:], *args[1:]]
    return keyword, args


def load_config(alias: str, config_path: str | Path | None = None) -> SSHSettings:
    """按别名加载 SSH 配置。文件缺失视为无配置，使用默认值。"""
    path = Path(config_path) if config_path else Path("~/.ssh/config").expanduser()
    settings = SSHSettings()

    if path.is_file():
        _apply_file(path, alias, settings)

    settings.hostname = _expand(settings.hostname or alias)
    settings.user = settings.user or _default_user()
    settings.port = settings.port if settings.port is not None else 22
    settings.identity_files = [_expand(p) for p in settings.identity_files]
    settings.certificate_files = [_expand(p) for p in settings.certificate_files]
    if settings.user_known_hosts:
        settings.user_known_hosts = _expand(settings.user_known_hosts)
    return settings


def _default_user() -> str:
    import getpass

    return getpass.getuser()


def _apply_file(path: Path, alias: str, settings: SSHSettings) -> None:
    matching = True

    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            keyword, args = _split_line(line)
        except ConfigError as exc:
            raise ConfigError(f"{path}:{line_no}: {exc}") from exc
        key = keyword.lower()

        if key == "host":
            if not args:
                raise ConfigError(f"{path}:{line_no}: Host 缺少模式")
            matching = _host_matches(args, alias)
            continue
        if key in _UNSUPPORTED_REPORT:
            raise ConfigError(
                f"{path}:{line_no}: {_UNSUPPORTED_REPORT[key]}不受支持"
            )
        if not matching:
            continue

        if key in _PROXY_OPTIONS:
            raise ConfigError(
                f"{path}:{line_no}: 检测到 {keyword.upper()}，"
                "首版仅支持直连，请移除跳板或代理配置"
            )
        if key in _SET_OPTIONS:
            if not args:
                raise ConfigError(f"{path}:{line_no}: {keyword} 缺少值")
            _apply_set(settings, key, args[0], path, line_no)
        elif key in _APPEND_OPTIONS:
            if not args:
                raise ConfigError(f"{path}:{line_no}: {keyword} 缺少值")
            getattr(settings, _APPEND_OPTIONS[key]).append(_expand(args[0]))
        # 其余指令与直连语义无关，忽略。


def _apply_set(
    settings: SSHSettings, key: str, value: str, path: Path, line_no: int
) -> None:
    attr = _SET_OPTIONS[key]
    if getattr(settings, attr) is not None:
        return  # 先出现的值优先
    if key in _INT_LIMITS:
        try:
            number = int(value)
        except ValueError as exc:
            raise ConfigError(f"{path}:{line_no}: {key} 需要整数") from exc
        low, high = _INT_LIMITS[key]
        if not low <= number <= high:
            raise ConfigError(f"{path}:{line_no}: {key} 超出范围 {low}-{high}")
        setattr(settings, attr, number)
    else:
        setattr(settings, attr, value)
