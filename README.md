# ssh-socks5d

通过一条**可自愈**的 SSH 连接提供本地 SOCKS5 代理：当 SSH 连接看起来
仍然在线、新开的转发请求却持续卡住时，自动探测并重建 SSH 连接，
期间本地入口保持监听。

详细设计与参数依据见 `DESIGN.md`。

## 用法

```sh
ssh-socks5d myserver --probe probe.example.org:443
```

- 始终监听 `127.0.0.1:1080`，按 `Ctrl+C` 退出。
- `--probe` 必需，可指定 1–3 个独立、稳定、允许重复建连的目标
  （必须从 SSH 服务器侧可达），按顺序轮换用于探测。
- 免认证的本地 SOCKS5 `CONNECT`，支持域名（由 SSH 服务器解析）、
  IPv4 与 IPv6；不支持 `BIND` 与 UDP 转发。

### 可选参数

| 参数 | 说明 |
| --- | --- |
| `--host` | 覆盖目标主机名（`HostName`） |
| `--port` | 覆盖 SSH 端口（`Port`） |
| `--user` | 覆盖登录用户名（`User`） |
| `--identity` | 指定私钥路径（`IdentityFile`），可重复 |
| `--cert` | 指定用户证书路径（`CertificateFile`），可重复 |
| `--config` | 指定 SSH 配置文件路径，默认 `~/.ssh/config` |
| `-v` | 更详细的日志 |

## 认证

1. 优先使用 `ssh-agent` 中已有的身份，无需输入任何口令。
2. 无可用 agent 时读取配置的私钥文件；加密私钥通过终端无回显输入
   一次口令解锁，之后重建连接不再询问。
3. 保留 `known_hosts` 主机密钥校验；未知或变更的主机密钥需由用户
   核实，不会自动跳过。
4. 配置中出现 `ProxyCommand` / `ProxyJump` / `Match` 时直接报错退出：
   首版仅支持直连。

## 健康探测与重建

- 距最近一次成功打开业务或探测通道满 30 秒发起一次探测（6 秒超时）。
- 第一次探测失败进入可疑状态，业务继续转发；第 12、24 秒复查。
- 连续三次失败且无新通道成功即重建；SSH 连接确认断开则立即重建。
- 登录成功但验证探测失败进入降级状态：真实请求仍可尝试，每 30 秒
  继续探测，重建间隔按 60/120/240/300 秒逐步延长。
- 重建期间新请求排队（最多 128 个，自收到完整 CONNECT 起最多等待
  25 秒），恢复后按到达顺序放行。

## 运行

```sh
.venv/bin/python -m ssh_socks5d myserver --probe probe.example.org:443
```

或安装后直接使用 `ssh-socks5d` 命令：

```sh
.venv/bin/pip install -e .
ssh-socks5d myserver --probe probe.example.org:443
```

## 测试

```sh
.venv/bin/python -m pytest tests -q
```
