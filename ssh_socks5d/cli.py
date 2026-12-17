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
from urllib.parse import urlsplit

import asyncssh

from . import credentials, obfs_proto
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
        description="通过一条可自愈的隧道连接（SSH / HTTP-OBFS）提供本地 SOCKS5 代理",
    )
    parser.add_argument(
        "alias",
        nargs="?",
        help="~/.ssh/config 中的主机别名 (--transport ssh 时必传)",
    )
    parser.add_argument(
        "--transport",
        choices=("ssh", "http-obfs"),
        default="ssh",
        help="隧道传输模式, 默认 ssh",
    )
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
        "--server", help="http-obfs 服务端 URL, 如 http://example.com:80/api/v1/stream",
    )
    parser.add_argument(
        "--psk-file", help="http-obfs 32 字节预共享密钥文件路径",
    )
    parser.add_argument(
        "--ws-path", help="覆盖 --server 中的 WebSocket 升级路径",
    )
    parser.add_argument(
        "--host-header", help="覆盖 HTTP Host 请求头",
    )
    parser.add_argument(
        "--user-agent",
        default=obfs_proto.DEFAULT_USER_AGENT,
        help="HTTP User-Agent 请求头伪装值",
    )
    parser.add_argument(
        "--cookie-name",
        default=obfs_proto.DEFAULT_COOKIE_NAME,
        help="鉴权令牌携带的 Cookie 名称",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="输出更详细日志",
    )
    return parser


def validate_args(parser: argparse.ArgumentParser, args) -> None:
    if args.transport == "ssh":
        if not args.alias:
            parser.error("ssh 模式必须提供主机别名 alias")
        return
    if args.alias:
        parser.error("http-obfs 模式不使用位置参数 alias")
    if not args.server:
        parser.error("http-obfs 模式必须提供 --server")
    if not args.psk_file:
        parser.error("http-obfs 模式必须提供 --psk-file")


def build_obfs_config(args) -> obfs_proto.ObfsClientConfig:
    parts = urlsplit(args.server)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"无效的 --server URL: {args.server!r}")
    use_tls = parts.scheme == "https"
    port = parts.port if parts.port is not None else (443 if use_tls else 80)
    ws_path = args.ws_path or parts.path or "/api/v1/stream"
    if not ws_path.startswith("/"):
        ws_path = "/" + ws_path
    host_header = args.host_header or parts.netloc
    psk = obfs_proto.load_psk(args.psk_file)
    return obfs_proto.ObfsClientConfig(
        connect_host=parts.hostname,
        connect_port=port,
        ws_path=ws_path,
        host_header=host_header,
        psk=psk,
        use_tls=use_tls,
        cookie_name=args.cookie_name,
        user_agent=args.user_agent,
    )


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
    if args.transport == "http-obfs":
        settings = build_obfs_config(args)
        auth = None
        logger.info(
            "目标 http-obfs %s:%d%s (conn 编号从 1 开始)",
            settings.connect_host, settings.connect_port, settings.ws_path,
        )
    else:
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
        logger.error("隧道错误，退出: %s", exc)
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
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_args(parser, args)
    if args.verbose:
        logging.getLogger("ssh_socks5d").setLevel(logging.DEBUG)
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        return 0
    except (ConfigError, obfs_proto.ObfsProtoError) as exc:
        logging.getLogger("ssh_socks5d").error("配置错误: %s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
