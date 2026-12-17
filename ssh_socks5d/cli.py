"""命令行入口与程序装配。

用法::

    ssh-socks5d myserver --probe probe.example.org:443

应用始终监听 127.0.0.1:1080。按 Ctrl+C 退出。
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys

import asyncssh

from . import credentials
from .manager import ConnectionManager, FatalError, ProbeTarget
from .ssh_config import ConfigError, load_config

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 1080

logger = logging.getLogger("ssh_socks5d.cli")


def parse_probe(value: str) -> ProbeTarget:
    """解析 host:port 探测目标，兼容 [IPv6]:port 写法。"""
    text = value.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or ":" not in text[end + 1:]:
            raise argparse.ArgumentTypeError(
                f"无效的探测目标 {value!r}，应为 [IPv6]:port"
            )
        host = text[1:end]
        port_text = text[end + 2:]
    else:
        host, _, port_text = text.rpartition(":")
        if not host:
            raise argparse.ArgumentTypeError(
                f"无效的探测目标 {value!r}，应为 host:port"
            )
    try:
        port = int(port_text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"无效的探测端口 {port_text!r}"
        ) from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"探测端口超出范围: {port}")
    if not host:
        raise argparse.ArgumentTypeError(f"无效的探测主机 {value!r}")
    return ProbeTarget(host=host, port=port)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-socks5d",
        description="通过一条可自愈的 SSH 连接提供本地 SOCKS5 代理",
    )
    parser.add_argument("alias", help="~/.ssh/config 中的主机别名")
    parser.add_argument(
        "--probe",
        action="append",
        required=True,
        type=parse_probe,
        metavar="HOST:PORT",
        help="健康探测目标，可指定 1-3 个独立稳定的服务（远端需可达）",
    )
    parser.add_argument("--host", help="覆盖目标主机名（HostName）")
    parser.add_argument("--port", type=int, help="覆盖 SSH 端口（Port）")
    parser.add_argument("--user", help="覆盖登录用户名（User）")
    parser.add_argument(
        "--identity", action="append",
        help="指定私钥路径（IdentityFile），可重复",
    )
    parser.add_argument(
        "--cert", action="append",
        help="指定用户证书路径（CertificateFile），可重复",
    )
    parser.add_argument(
        "--config", help="指定 SSH 配置文件路径，默认 ~/.ssh/config",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="输出更详细日志",
    )
    return parser


def apply_overrides(settings, args) -> None:
    if args.host:
        settings.hostname = args.host
    if args.user:
        settings.user = args.user
    if args.port is not None:
        if not 1 <= args.port <= 65535:
            raise ConfigError(f"SSH 端口超出范围: {args.port}")
        settings.port = args.port
    if args.identity:
        settings.identity_files = args.identity
    if args.cert:
        settings.certificate_files = args.cert


async def amain(args) -> int:
    settings = load_config(args.alias, args.config)
    apply_overrides(settings, args)
    logger.info(
        "目标 %s@%s:%d (conn 编号从 1 开始)",
        settings.user, settings.hostname, settings.port,
    )

    try:
        auth = await credentials.prepare(
            settings.identity_files, settings.certificate_files
        )
    except credentials.CredentialsError as exc:
        logger.error("认证准备失败: %s", exc)
        return 2

    manager = ConnectionManager(settings, auth, args.probe)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, manager.request_stop)
        except NotImplementedError:
            pass  # 平台不支持信号处理时依赖 KeyboardInterrupt

    server = None
    try:
        server = await asyncio.start_server(
            manager.handle_client, LISTEN_HOST, LISTEN_PORT
        )
    except OSError as exc:
        logger.error("无法监听 %s:%d: %s", LISTEN_HOST, LISTEN_PORT, exc)
        return 2
    logger.info("SOCKS5 监听 %s:%d", LISTEN_HOST, LISTEN_PORT)

    try:
        await manager.run()
    except FatalError as exc:
        logger.error("致命错误，退出: %s", exc)
        return 3
    except KeyboardInterrupt:
        manager.request_stop()
    except asyncssh.Error as exc:
        logger.error("SSH 错误，退出: %s", exc)
        return 3
    finally:
        if server is not None:
            server.close()
            await server.wait_closed()
    return 0


def main(argv=None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    # asyncssh 内部日志含转发目标与连接细节，默认关闭以免泄露业务目标。
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    args = build_parser().parse_args(argv)
    if args.verbose:
        logging.getLogger("ssh_socks5d").setLevel(logging.DEBUG)
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        return 0
    except ConfigError as exc:
        logging.getLogger("ssh_socks5d").error("配置错误: %s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
