# HTTP 混淆隧道协议与双端架构设计

## 目标与约束

为应对网络对标准 SSH 协议指纹 (`SSH-2.0-` 明文握手) 与非常规端口的拦截及主动探测, 本设计在保留 `ssh-socks5d` 现有本地 `SOCKS5` 入口与连接自愈状态机的前提下, 新增一套运行在 `80` 端口 (或挂在 Nginx 等反向代理之后) 的 HTTP 混淆代理服务端, 并为 `ssh-socks5d` 增加对应的客户端传输后端.

服务端不再转发至本机 `sshd`, 而是直接充当远端出站代理节点: 鉴权并解混淆后, 解析客户端传入的目标域名并建立出站 TCP 连接. 客户端与服务端继续使用 **Python, `asyncio` 和 `cryptography`** (已由 `asyncssh` 引入), HTTP/1.1 握手与 RFC 6455 WebSocket 帧编解码采用零新增外部依赖的自研轻量实现 (方案 A).

```sh
# 服务端: 挂在 Nginx 后 (监听回环端口) 并以本地目录作为伪装站点
http-obfs-server --listen 127.0.0.1:8080 --psk-file /etc/ssh-obfs/psk --ws-path /api/v1/stream --decoy-dir /var/www/decoy

# 客户端: 通过 HTTP 混淆隧道连接远端 (本地仍监听 127.0.0.1:1080)
ssh-socks5d --transport http-obfs --server http://example.com:80/api/v1/stream --psk-file ~/.config/ssh-obfs/psk --probe probe.example.org:443
```

- 保持 `ssh-socks5d` 原有 `SSH` 后端完整可用, 通过 `--transport` (`ssh` / `http-obfs`) 切换传输实现.
- 本地入口仍固定提供免认证 `SOCKS5 CONNECT` (支持域名, IPv4, IPv6), 域名交给远端服务端解析 (`socks5h` 语义).
- 同一时刻客户端最多维持一条到远端服务端的混淆 WebSocket 长连接, 内部多路复用承载所有业务子流与健康探测, 复用 `ssh_socks5d/manager.py` 的探测, 排队与自愈状态机.
- 服务端必须在严格符合 HTTP/1.1 与 RFC 6455 语义下工作, 确保可不经魔改直接挂在 Nginx 标准 WebSocket 反向代理之后.
- 任何未通过鉴权的 HTTP 请求或异常探测均不得返回 `401`, `403` 或 WebSocket 协议错误提示, 一律静默回落至伪装站点响应.

## 架构

```text
应用 ── SOCKS5 ──> 127.0.0.1:1080
                         │
                  协商与限时排队
                         │
                         ▼
               ConnectionManager ──> TunnelBackend (抽象边界)
                                         ├── SSHBackend (asyncssh) ──> sshd
                                         └── ObfsHTTPBackend (MuxSession)
                                                   │
                                     HTTP/1.1 Upgrade + WS Binary Frames
                                     (AEAD 加密 + 随机 Padding + 多路复用)
                                                   │
                                                   ▼
                                         [可选 Nginx 反向代理]
                                                   │
                                                   ▼
                                            http-obfs-server
                                         ├── 未鉴权/普通请求 ──> 静态伪装站 / 诱饵上游
                                         └── 鉴权通过隧道    ──> 远端 DNS 解析 + 出站 TCP
```

客户端侧将 `ssh_socks5d/manager.py` 中原本直接依赖 `asyncssh.connect()` 与 `conn.open_connection()` 的操作抽离为 `TunnelSession` / `TunnelBackend` 接口. `SSHBackend` 与 `ObfsHTTPBackend` 对外暴露同构的连接与流接口, 返回的流对象实现 `ssh_socks5d/relay.py` 所需的 `.read()`, `.write()`, `.drain()`, `.write_eof()` 与 `.close()`, 使原有状态机 (`NORMAL`, `SUSPECT`, `DEGRADED`, `REBUILDING`, `STOPPED`), 排队队列与半关闭转发逻辑无需分叉即可直接复用.

下面的 Python 片段展示后端抽象的边界:

```python
from typing import Protocol


class TunnelStream(Protocol):
    async def read(self, n: int = -1) -> bytes: ...
    def write(self, data: bytes) -> None: ...
    async def drain(self) -> None: ...
    def write_eof(self) -> None: ...
    def close(self) -> None: ...


class TunnelSession(Protocol):
    async def open_connection(
        self, host: str, port: int
    ) -> tuple[TunnelStream, TunnelStream]: ...
    async def probe(self, host: str, port: int) -> None: ...
    def close(self) -> None: ...
    def abort(self) -> None: ...
    async def wait_closed(self) -> None: ...
```

## HTTP 伪装与握手鉴权

1. **预共享密钥 (`PSK`).** 双方共享 `32` 字节随机密钥 (以十六进制或 Base64 存于 `--psk-file`, 禁止通过命令行参数或环境变量明文传递). 服务端与客户端启动时校验密钥长度, 格式错误立即报告并退出.
2. **标准 HTTP/1.1 升级请求.** 客户端连接到 `--server` 指定的地址后, 发送标准 `GET <ws_path> HTTP/1.1` 请求, 必须包含常规浏览器风格请求头 (`Host`, `User-Agent`, `Accept`, `Accept-Language`, `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version: 13`), 并可选支持通过 `--host-header` 覆盖 `Host` 头以配合 CDN 或虚拟主机路由.
3. **动态鉴权令牌.** 鉴权信息伪装在 HTTP `Cookie` 头 (例如 `Cookie: _session=<b64url_token>`) 或可配置常规请求头中, 令牌原始字节固定为 `36` 字节:

```text
+---------------+-------------------+------------------+
| ts (4B BE u32)| client_nonce (16B)| hmac (16B)       |
+---------------+-------------------+------------------+
```

   其中 `hmac = HMAC-SHA256(PSK, ts_4B || client_nonce_16B || ws_path_utf8)[:16]`. HMAC 输入故意不绑定客户端源 IP, TCP 端口与 `Host` 头, 防止经过 Nginx 反向代理改写头部或 NAT 转换后验签失败.
4. **防重放与抗主动探测.** 服务端收到 HTTP 请求后按以下顺序检查:
   - 请求方法为 `GET`, 路径精确匹配配置的 `ws_path`, 且包含合法 `Upgrade: websocket` 与 `Sec-WebSocket-Key`.
   - 解码令牌后检查 `abs(server_unix_ts - ts) <= 60` 秒.
   - 使用常量时间比较 (`hmac.compare_digest`) 校验 `hmac`; 验签失败的 `nonce` 不写入去重表, 避免伪造请求污染去重缓存.
   - 验签通过后在滑动去重表 (TTL `120` 秒, 上限 `65536` 条, 超限时淘汰最旧条目或限制新建) 中检查 `client_nonce` 未曾出现, 防止中间人或主动探测者原样重放抓包到的合法握手.
   - **静默回落原则:** 任意检查失败时, 服务端不得返回 `401`, `403`, `400` WebSocket 错误或自定义提示头, 必须立即把该请求交给伪装处理器处理 (读取 `--decoy-dir` 返回正常的 `200`/`404` 页面, 或透传给 `--decoy-upstream`), 并在处理完当前 HTTP 请求后按标准 `Connection` 头保持或关闭连接.
5. **升级响应.** 鉴权与去重均通过后, 服务端将 `client_nonce` 写入去重表, 并返回标准 `101 Switching Protocols` 响应 (计算 `Sec-WebSocket-Accept`, 保留可配置的 `Server` 头如 `nginx`, 不输出任何库指纹头).
6. **Nginx 反向代理配置要求.** 当服务端运行在 Nginx 后方时, Nginx 仅需对 `ws_path` 启用标准 WebSocket 透传:

```nginx
location /api/v1/stream {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 90s;
    proxy_buffering off;
}
```

## 加密传输与混淆协议

WebSocket 升级完成后, 底层不再存在明文 SSH 加密层, 协议本身必须提供机密性, 完整性, 抗重放以及包长混淆能力.

### 密钥派生与会话确认

1. 升级完成后, 服务端立即生成随机 `server_nonce (16B)`, 使用初始化密钥 `init_key = HKDF-SHA256(PSK, salt=client_nonce, info=b"ssh-obfs-init", length=32)` 加密首条 `SERVER_HELLO` 控制帧 (`seq = 0`, 方向标识 `b"s2c-init"`), 载荷携带 `server_nonce || client_nonce` 回显.
2. 客户端解密 `SERVER_HELLO` 并核对回显的 `client_nonce` 一致后, 双方完成双向身份确认.
3. 随后双方派生两条方向隔离的会话密钥 (避免双向 `nonce` 碰撞):
   - `c2s_key = HKDF-SHA256(PSK, salt=client_nonce || server_nonce, info=b"c2s-aead", length=32)`
   - `s2c_key = HKDF-SHA256(PSK, salt=client_nonce || server_nonce, info=b"s2c-aead", length=32)`

### RFC 6455 帧与 AEAD 封装

1. **WebSocket 帧层.** 所有业务与控制帧均使用 RFC 6455 二进制帧 (`opcode = 0x02`); 控制保活允许使用标准 `Ping (0x09)` / `Pong (0x0a)` 与 `Close (0x08)`. 客户端发送的所有帧必须按 RFC 6455 规范设置 `MASK=1` 与随机 4 字节 masking key; 服务端发送的所有帧设置 `MASK=0`. 拒绝超长帧 (单帧上限 `64 KiB` + 头部/填充余量) 及非预期文本帧 (`0x01`). 收到分片帧 (`FIN=0` + `0x00` continuation) 时按规范重组并受同一最大消息长度上限约束.
2. **帧内 AEAD 加密.** 每条二进制 WebSocket 帧的 payload 为一条完整加密记录, 使用 `ChaCha20Poly1305`:
   - `nonce (12B)`: `4` 字节全零 + `8` 字节大端无符号单调递增序号 `seq` (客户端与服务端各自从 `0` 起步, 每发送一帧加 `1`; 注意 `SERVER_HELLO` 占用服务端 `init_key` 的 `seq = 0`, 切换为 `s2c_key` 后 `seq` 重新从 `0` 起步). 接收端维护预期 `recv_seq`, 收到解密成功帧后严格推进 `recv_seq += 1`, 拒绝任何乱序, 重复或 `ChaCha20Poly1305` 校验失败的帧并立即终止会话.
   - `aad`: 绑定方向与当前 `seq` (`direction_byte || seq_8B`), 防止密文跨方向反射.
   - `ciphertext + tag (16B)`: 对内层明文帧进行认证加密.
3. **随机长度填充 (Padding).** 因服务端到客户端的 WebSocket 帧按标准不加 mask, 且固定控制帧 (`OPEN_OK`, `EOF`, `PROBE`) 若不填充会暴露特征包长, 内层明文在加密前统一附加随机填充:

```text
内层明文布局 (AEAD 加密前):
+----------------+-------------+----------+------------------+-----------+----------------+---------------+
| stream_id (4B) | msg_type(1B)| flags(1B)| payload_len (2B) | payload   | pad_len (2B)   | random_pad    |
+----------------+-------------+----------+------------------+-----------+----------------+---------------+
```

   - 控制帧 (`OPEN`, `OPEN_OK`, `EOF`, `PROBE` 等) 与短数据帧默认附加随机长度填充 (例如 `16..128` 字节随机填充, 大数据帧可按小比例随机填充如 `0..64` 字节), `pad_len` 位于密文内部并受 AEAD 保护.
   - 解析端校验 `4 + 1 + 1 + 2 + payload_len + 2 + pad_len == len(plaintext)`, 任意越界或长度不匹配均视为协议破坏并关闭连接.

## 多路复用与业务转发

```text
[MuxSession]
  ├── writer_loop: 从有界发送队列取出帧 -> AEAD 加密 + Padding -> WS 二进制帧发送
  └── reader_loop: 读取 WS 二进制帧 -> AEAD 解密 -> 按 stream_id 分发至对应子流
```

### 控制消息类型

| `msg_type` | 名称 | 方向 | `stream_id` | 载荷说明 |
| --- | --- | --- | --- | --- |
| `0x01` | `SERVER_HELLO` | `S -> C` | `0` | `server_nonce(16B) \|\| client_nonce(16B)` (使用 `init_key` 加密) |
| `0x02` | `OPEN` | `C -> S` | `>= 1` | `[atyp: 1B][addr][port: 2B BE]` (复用 `socks5.py` 地址格式) |
| `0x03` | `OPEN_OK` | `S -> C` | `>= 1` | 空载荷, 表示远端 TCP 建连成功 |
| `0x04` | `OPEN_ERR` | `S -> C` | `>= 1` | `[socks5_rep: 1B]`, 映射为 SOCKS5 错误码 |
| `0x05` | `DATA` | `C <-> S` | `>= 1` | 业务字节流 (单帧最大 `32 KiB`) |
| `0x06` | `EOF` | `C <-> S` | `>= 1` | 单向半关闭 (`write_eof()`) |
| `0x07` | `RST` | `C <-> S` | `>= 1` | 异常重置, 立即中止该子流 |
| `0x08` | `WINDOW_UPDATE` | `C <-> S` | `>= 1` | `[increment: 4B BE u32]`, 补充对端子流发送窗口 |
| `0x09` | `PROBE` | `C -> S` | `0` | `[probe_id: 4B][atyp: 1B][addr][port: 2B BE]` |
| `0x0a` | `PROBE_RES` | `S -> C` | `0` | `[probe_id: 4B][ok: 1B][err_rep: 1B]` |

### 建连, 转发与子流级背压

1. **远端建连.** 客户端调用 `open_connection(host, port)` 时分配全局递增的奇数 `stream_id` (若仅客户端发起子流, 单调递增偶数/奇数均可, 建议客户端用 `1, 2, 3...`), 编码 `OPEN` 帧发送后等待对应 `OPEN_OK` / `OPEN_ERR`. 服务端收到 `OPEN` 后在 `connect_timeout` (`15` 秒) 内异步解析域名并建立 TCP 连接; 成功回传 `OPEN_OK`, 失败按异常类型映射为 `REP_CONNECTION_REFUSED` (`0x05`), `REP_HOST_UNREACHABLE` (`0x04`), `REP_NETWORK_UNREACHABLE` (`0x03`) 或 `REP_GENERAL_FAILURE` (`0x01`) 回传 `OPEN_ERR`.
2. **子流级流控 (Credit-Based Window).** 因为所有子流共享同一条 WebSocket 连接, 若不限制单条子流的未消费数据量, 单个慢速下载端会导致 `reader_loop` 阻塞或内存暴涨, 进而造成同隧道其他正常连接队头阻塞.
   - 每个子流初始双向接收窗口为 `256 KiB` (`INITIAL_WINDOW = 262144`).
   - 发送方每发出一帧 `DATA`, 扣减对应子流的远端可用窗口; 当可用窗口耗尽时, 该子流的本地发送 `drain()` 挂起等待 `WINDOW_UPDATE`, 不阻塞其他子流与全局 `reader_loop`.
   - 接收方将 `DATA` 写入本地 `MuxStreamReader` 缓冲 (或已成功写入远端 TCP), 当应用/对端消费累计达到 `128 KiB` (`WINDOW_INITIAL // 2`) 时回传 `WINDOW_UPDATE`, 并可同步控制上游 TCP `pause_reading()` / `resume_reading()`.
   - 若收到超过当前剩余窗口的 `DATA` 帧, 立即对该子流发 `RST` 并清理.
3. **半关闭与资源清理.** 任一端读到 EOF 时向对端发送 `EOF`, 对端向本地 `socket` 调用 `write_eof()` 保留反向传输能力; 双方均完成 EOF 或收到 `RST` 时释放 `stream_id` 记录. 隧道断开或被替换时, 本地所有在途子流立即收到 EOF/异常通知并退出, 禁止跨会话重放已转发数据.

## 健康探测, 重建与后端适配

### 探测与保活

- **健康探测 (`PROBE`).** 当 `ConnectionManager` 发起探测时, `ObfsHTTPBackend` 发送 `PROBE` 帧 (携带唯一 `probe_id` 与目标 `host:port`), 超时为 `6` 秒. 服务端执行 `asyncio.open_connection(target.host, target.port)` 验证能否在远端成功完成 TCP 三次握手后立即关闭, 不发送任何应用字节, 回传 `PROBE_RES`. 客户端在收到 `PROBE_RES(ok=1)` 时返回成功; 失败或超时由 `ConnectionManager` 按现有的 `NORMAL -> SUSPECT -> DEGRADED -> REBUILDING` 状态机处理.
- **Nginx 空闲保活.** 为避免无业务流量时被 Nginx (`proxy_read_timeout`) 或中间 NAT 设备回收空闲连接, 客户端每隔 `20` 秒无上行帧时发送 WebSocket `Ping (0x09)`, 服务端立即回复 `Pong (0x0a)`; 若连续保活超时或底层传输断开, 触发 `wait_closed()` 通知 `ConnectionManager` 立即进入重连流程.

### 超时与参数建议

| 参数 | 建议值 | 说明 |
| --- | --- | --- |
| `handshake_timeout` | `10` 秒 | HTTP 升级握手与 `SERVER_HELLO` 完成上限 |
| `token_skew_window` | `+-60` 秒 | 鉴权令牌允许的系统时钟偏差 |
| `nonce_replay_ttl` | `120` 秒 | `client_nonce` 去重表保留时长 |
| `ws_ping_interval` | `20` 秒 | 客户端空闲保活周期, 需小于 Nginx `proxy_read_timeout` |
| `max_ws_frame` | `65536` 字节 | 单条 WebSocket 帧载荷上限 |
| `max_data_chunk` | `32768` 字节 | 单条 `DATA` 帧最大业务载荷 |
| `stream_window` | `262144` 字节 | 子流初始流控窗口 (`256 KiB`) |
| `max_streams_per_session` | `256` | 单会话并发子流上限, 防止资源耗尽 |

### 错误分类与退避

`ConnectionManager` 沿用现有的登录退避序列 (`1, 2, 4, 8, 16, 30` 秒) 与 `FatalError` 机制:
- **致命错误 (立即退出):** 本地 `127.0.0.1:1080` 被占用, `PSK` 文件缺失/格式错误, URL/配置非法.
- **可重试错误 (退避重连):** TCP 连接失败, HTTP 升级返回非 `101` (例如服务端暂时未就绪或中途 Nginx 返回 `502`/`504`), `SERVER_HELLO` 密钥确认失败, 超时或链路中断. (注: 若由于客户端与服务端 `PSK` 不匹配导致回落为伪装页 `200`/`404`, 日志应明确提示收到非 `101` 响应以便排查密钥与路径配置, 同时仍保持指数退避而非盲目高频重连.)

## 服务端伪装与安全边界

1. **伪装回落模式.**
   - **静态目录 (`--decoy-dir`):** 按常规静态 Web 服务器响应 `GET` / `HEAD`, 支持常见扩展名 `Content-Type` 映射与目录默认 `index.html`, 路径穿越检查 (`Path.resolve()` 校验位于根目录内), 不存在时返回标准 `404` HTML.
   - **诱饵反代 (`--decoy-upstream`):** 将未通过鉴权的完整 HTTP 请求转发至本机已有网站 (如 `127.0.0.1:8081`), 原样返回状态码, 头部与响应体, 使主动探测者无法通过指纹或页面差异识别代理服务.
2. **资源与安全限制.**
   - HTTP 头部最大读取 `8 KiB`, 头部读取超时 `10` 秒, 防止慢速 HTTP 攻击 (`Slowloris`).
   - 限制全局最大并发 WebSocket 会话数 (默认 `64`) 与单会话最大并发子流数 (默认 `256`).
   - 若服务端需直接监听 `80` 端口而非挂在 Nginx 后方, 建议通过 `systemd` `AmbientCapabilities=CAP_NET_BIND_SERVICE` 赋予最小端口绑定权限, 避免以 `root` 身份运行进程.
   - 可选支持 `--deny-private` 参数, 拒绝客户端 `OPEN` 指向服务端侧 `127.0.0.0/8`, `::1`, 私有网段或云厂商元数据地址 (`169.254.169.254`), 防止异常情况下的 SSRF 风险 (需放行 `--probe` 或内网业务时可关闭).

## 代码模块规划与可观测性

### 拟新增与修改文件

- `ssh_socks5d/obfs_proto.py` (新增): 动态鉴权令牌编解码与去重缓存, `HKDF` 密钥派生, `ChaCha20Poly1305` 帧加解密与随机填充, RFC 6455 帧与 HTTP/1.1 握手读写工具.
- `ssh_socks5d/mux.py` (新增): `MuxSession`, `MuxStreamReader`, `MuxStreamWriter` 多路复用与子流级窗口流控实现.
- `ssh_socks5d/obfs_server.py` (新增): 服务端主循环, HTTP 伪装回落 (`--decoy-dir` / `--decoy-upstream`), WebSocket 升级与出站转发, 注册 `http-obfs-server` 入口.
- `ssh_socks5d/manager.py` (修改): 抽象 `TunnelBackend` / `TunnelSession`, 将现有 `AsyncSSH` 封装为 `SSHBackend`, 新增 `ObfsHTTPBackend`.
- `ssh_socks5d/cli.py` (修改): 支持 `--transport ssh|http-obfs` 及混淆隧道参数, 保持现有 `ssh-socks5d <alias> --probe ...` 完全向后兼容.
- `pyproject.toml` (修改): 在 `[project.scripts]` 中补充 `http-obfs-server = "ssh_socks5d.obfs_server:main"`.

### 可观测性与验收

默认日志仅记录连接编号, 握手耗时, 回落计数, `stream_id` 开闭统计, 探测耗时, 重建原因与退避状态; 默认不记录 `PSK`, 令牌原文, 业务目标域名/IP 或转发字节内容.

| 场景 | 预期结果 |
| --- | --- |
| 直接用 `curl` 或浏览器访问 `80` 端口或 `ws_path` | 返回伪装静态页或诱饵网站响应, 无 `401`/`403` 或 WebSocket 报错头 |
| 重放已抓包的合法 `Upgrade` 请求 | 被服务端 `client_nonce` 去重表拦截并静默回落至伪装站点 |
| 挂在标准 Nginx WebSocket 反向代理后运行 | 客户端正常通过 `101` 升级, 空闲超过 `90` 秒由 `Ping`/`Pong` 保活不断线 |
| 帧流量抓包检查 | 上下行 WebSocket 帧均为高熵密文与随机长度分布, 无 `SSH-2.0` 或 `SOCKS5` 特征 |
| 并发下载与网页请求同时复用同一隧道 | 单个子流消费缓慢时触发该流窗口背压, 不阻塞其他并发子流与健康探测 |
| 远端出站黑洞导致 `PROBE` 连续超时 | `ConnectionManager` 在约 `60` 秒内重建隧道, 本地 `127.0.0.1:1080` 保持监听与排队 |
| 服务端与客户端分别按 `Ctrl+C` 退出 | 监听器关闭, 在途子流与底层传输完整释放, 无残留后台任务 |
| 保持 `--transport ssh` 启动原模式 | 行为与既有 `ssh-socks5d` 完全一致, 现有单测与端到端测试全部通过 |
