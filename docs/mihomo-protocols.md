# mihomo 协议兼容进度

以 mihomo v1.19.36 的 [出站注册表](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/parser.go) 和 [命名入站注册表](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/listener/parse.go) 为准。按 YAML 的 `type` 计数，包含内置动作和组网类型。表中“已接入”表示 rill 有对应的运行时代码，各选项、平台和传输层仍需单独核对。验证通过的范围见下文。

| 范围 | 数量 | 类型 |
|---|---:|---|
| 默认桌面出站 | 20 | `ss`, `ssr`, `socks5`, `http`, `vmess`, `vless`, `snell`, `trojan`, `hysteria`, `hysteria2`, `tuic`, `gost-relay`, `naive`, `direct`, `dns`, `reject`, `rematch`, `anytls`, `mieru`, `sudoku` |
| 可选出站 | 9 | `trusttunnel`, `shadowquic`, `ssh`, `wireguard`, `masque`, `openvpn`, `tailscale`, `zerotier`, `easytier` |
| 默认桌面命名入站 | 19 | `socks`, `http`, `tproxy`, `redir`, `mixed`, `tunnel`, `tun`, `vless`, `trojan`, `snell`, `anytls`, `naive`, `vmess`, `trusttunnel`, `hysteria2`, `hysteria2-realm`, `tuic`, `mieru`, `sudoku` |
| 可选命名入站 | 2 | `shadowsocks`, `shadowquic` |

共 29 个出站、21 个命名入站有运行时实现。按类型统计无法说明某个现有节点能否直接迁移，请核对下表。Shadowsocks 入站需要 `listener-shadowsocks`，ShadowQUIC 入站与可选出站使用同名 feature，TrustTunnel QUIC 另需 `trusttunnel-h3`。XPro 是 rill 扩展，未计入。另见[迁移指南](migration-from-go-mihomo.md)。

## 组合构建与验证

```sh
cargo build --locked --release -p rill-app --features mihomo-protocols
MIHOMO_BIN=/path/to/mihomo SINGBOX_BIN=/path/to/sing-box GOST_BIN=/path/to/gost bash tests/protocol_interop.sh
```

组合构建用于互通测试。**Tailscale 0.8.1 上游明确标记为不稳定且不安全，不推荐部署到生产环境。** EasyTier 使用 LGPL v3 的[内嵌核心](../vendor/easytier/README.md)。部署时可以只启用需要的可选项。协议逻辑运行在 rill 进程内，沿用项目现有 BoringSSL、quiche 等原生依赖。测试用的外部进程不会被打包成代理后端。依赖边界见 [ADR 0015](adr/0015-protocol-features.md)。

测试脚本需要仓库固定的 Rust 工具链、OpenSSL、Go（控制面测试指定 1.25.5）、mihomo v1.19.36、sing-box 1.14.0、GOST v3.3.0 和 Python 的 `asyncssh`、`bcrypt`、`aioquic`、`cryptography`、`dpkt`、`h2`。可以用 `RILL_BIN=target/debug/rill` 指定调试构建。Tailscale 测试单独编译 Rust 测试程序，在临时工作区给 TLS 库配置单次测试根证书，连接本机的 HTTPS 控制面和 DERP。该脚本不使用外部账号。测试涉及临时端口和本机网络接口，请勿在性能测量期间运行。

| 类型 | 已验证的数据路径 | 当前边界 |
|---|---|---|
| HTTP、SOCKS5、Mixed、Shadowsocks、Direct | 两套内核互换客户端和服务器，HTTP CONNECT、SOCKS5、SS AES-128-GCM。SOCKS5 和 SS 同时测 UDP | Mixed 分别使用 HTTP、SOCKS5 客户端，出站使用具名 Direct 回显 |
| DNS、Reject 出站 | 两套内核分别验证 DNS over TCP、UDP 和连接拒绝 | 使用本机 hosts 静态记录，检查原始 DNS ID 和应答地址，拒绝的连接不得到达回显服务 |
| GOST relay 出站 | 两套内核分别连接 GOST，TCP 和加密 WebSocket 复用均验证 TCP、UDP | 其他选项见下方 GOST 验证说明 |
| SSR 出站 | Python 独立对端分别对照 mihomo 与 rill，TCP、UDP，AES-128-CTR，4 种认证和 3 种混淆的组合 | `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1`，`plain`、`http_simple`、`http_post`。缺少 auth_chain 和 TLS ticket |
| Hysteria 出站 | sing-box，v3 握手、文本及 Base64 认证、明文和 XPlus 外层、TCP 和 UDP | 缺少 Brutal 拥塞控制 |
| TUIC 双向 | mihomo v4、v5，原生数据报与流模式，TCP、UDP、错误认证 | v4 原生数据报受路径 MTU 限制，测试为 900 字节。v5 验证了 1400 字节分片 |
| Hysteria2 入站 | mihomo，HTTP/3 认证，普通与 Salamander，TCP、UDP、错误认证 | 按 mihomo 使用的静态 QPACK 子集解析。未覆盖通用 HTTP/3 服务或所有流控参数 |
| Hysteria2 Realm 入站 | 对照 mihomo 的 HTTP 与 HTTPS，Bearer、注册、心跳、SSE、打洞消息、过期与删除 | 信令服务，未验证 HTTP/2 客户端或真实 NAT 环境 |
| ShadowQUIC 双向 | mihomo，TCP、UDP 原生与流模式、错误凭据 | JLS 上游只取 SNI，未认证连接关闭，缺少上游回落转发 |
| Mieru 双向 | mihomo，TCP 传输、标准握手、TCP 与 SOCKS UDP 封装 | 单端口、单会话。缺少 UDP 底层、端口范围、流量模板与复用 |
| Sudoku 双向 | mihomo，v1 PSK，ChaCha20-Poly1305 或 AES-128-GCM、ASCII 与熵表、传统 HTTP 头或无头、TCP 与 UDP | 缺少 v2 和多路复用 |
| Rematch 出站 | 对照 mihomo，TCP 与 UDP，子规则、具名重匹配与组内引用 | 路由动作，拒绝循环引用 |
| SSH 出站 | AsyncSSH，密码、加密 Ed25519 私钥、主机密钥检查、同连接多个 TCP 通道 | 内联密钥，TCP 转发。建议显式配置 `host-key` |
| WireGuard 出站 | sing-box，内联、单节点和多节点 peers、重叠网段最长前缀、PSK、IPv4 TCP 与 UDP | 缺少 Amnezia 与远程 DNS |
| MASQUE 出站 | Python H2、aioquic H3 独立 CONNECT-IP 对端，ECDSA、公钥校验、TCP 与 UDP | Cloudflare 的 cf-connect-ip 子集。未测试真实运营商，缺少 h3-l4proxy |
| OpenVPN 出站 | rill 和 mihomo 各自连接 Python TLS 与 IP 测试对端。TCP AES-128-GCM、UDP AES-256-GCM、错误 CA | key-method 2，数据 V1/V2。缺少 tls-auth、tls-crypt、压缩、重协商和远程 DNS |
| Tailscale 出站 | 临时双节点、官方 Go testcontrol 和本机 DERP，TCP 与 UDP | 需要 `ephemeral: true`、`auth-key` 和 HTTPS。缺少持久状态、出口节点、子网路由和 TUN 物理接口绑定。冷启动等待用户态网络栈装好地址，重复的 DERP 地图不再引发探测循环。未验证真实账号或公网中继 |
| ZeroTier 出站 | 与 mihomo 同版本的 zerotier-go，私有 planet、ad hoc IPv4 与 IPv6 6plane，TCP 与 UDP | 仅 `ffXX000000000001` 和全端口 IPv6 `ff0000ffff000000`、显式 `identity-secret`、指向 rill 主目录内文件的 `planet`，静态根节点直连、协议 v11。缺少受管网络、动态发现和转发 |
| EasyTier 出站 | 两个独立 EasyTier Rust 核心，TCP 和 UDP 底层分别传输网内 TCP、UDP | 静态 IPv4、显式 peers 或 listeners、加密手动链路。缺少 DHCP、自动打洞、出口与子网代理 |
| 命名 TUN 入站 | Linux arm64 混合栈，真实 TUN 设备、IN-NAME、TCP/UDP DNS 劫持、路由排除、出口切换与清理 | 与顶层 [TUN](tun.md) 共用设备。只允许一个活动设备，命名形式默认关闭 auto-route |
| TProxy、Redir | Linux arm64 的 nftables REDIRECT、UDP TPROXY、命名 Redir 的 IN-NAME、规则清理 | Redir 复用外部防火墙的 TCP 重定向逻辑。macOS pf 未在此次运行中验证 |

### 2026-12-29 互通结果

在 macOS 15.6 arm64 的 `mihomo-protocols` 组合构建上（Release 版 36,437,616 字节，SHA-256 为 `9ae72dec28ed743b28d045ab79094debcee66e6d789d0d405badd4e607364fa1`），`tests/protocol_interop.sh` 输出 135 条通过记录，其中一条仅验证透明代理配置。EasyTier 的加密网内回环由独立的 Rust 测试验证，另计一项。上述数字包含相同协议在不同角色、认证方式或轮次下的记录。Tailscale 与 EasyTier 使用单独构建的测试程序。

Linux arm64 的测试在隔离网络命名空间中完成，使用 Rust 1.98.1 离线构建的组合调试版。该次测试早于 Mieru、Sudoku 的吞吐优化和 VLESS、TrustTunnel 的 UDP 出站修复。TProxy 与 Redir 共通过 33 项。顶层 TUN 与命名 TUN 各通过 25 项。因 Docker Hub 拉取超时，本次从 Debian Bookworm 基础镜像安装构建工具并运行仓库的 `guest-init.sh`，使用 `--network none` 和容器内的网络设备。未修改宿主机路由。以下命令适用于独立的 Linux 测试环境，TUN 脚本会创建并清理名为 `rt-host` 和 `rt-net` 的网络命名空间。

```sh
RILL_REQUIRE_DOCKER=1 bash tests/test_tproxy_docker.sh
cargo build --locked -p rill-app --features mihomo-protocols
sudo bash tests/tun-global/tun-e2e.sh target/debug/rill
sudo bash tests/tun-global/tun-e2e.sh target/debug/rill --named
```

Tailscale 本地测试默认启动三轮。可用 `TAILSCALE_TEST_ROUNDS=40 python3 -Bu tests/tailscale_interop.py` 重现压力测试。2026-12-29 在 macOS arm64 连续通过 40 轮，每轮创建新的控制面与两个设备，验证首次 TCP 拨号、双向 TCP 和 UDP 收发以及退出阶段的后台错误。

### 和 mihomo 互联时的注意事项

mihomo v1.19.36 的 TrustTunnel TLS 监听器接受 HTTP/2 前言，但可能不返回 ALPN 结果。连接已知的这类端点时，可以在 rill 出站明确设置 `h2-prior-knowledge: true`。该选项只允许 TLS 未选择 ALPN 的情况，证书链、主机名检查保持原设置，不能和 `quic: true` 同时使用。默认仍要求 ALPN 协商到 `h2`。

mihomo v1.19.36 的 TrustTunnel 服务端不会在 UDP 回复中保留客户端提供的地址和端口。启用 `h2-prior-knowledge` 时，rill 为每个 UDP 会话使用独立的 `_udp2` 流，共享底层 HTTP/2 连接。使用标准 TrustTunnel 端点时，保持默认配置即可让多个 UDP 会话复用同一条流。

[协议性能对照](benchmarks/protocol-matrix-2026-12.md)包含双向 TCP 吞吐、UDP 往返延迟、原始计时与复现命令。[优化与复测](benchmarks/protocol-tuning-2026-12.md)列出 ShadowQUIC 和 Sudoku 的改动前后数据及仍落后于 mihomo 的项目。
最新一轮的 [AnyTLS 和 TrustTunnel 出站复测](benchmarks/protocol-outbound-2026-12.md)包含单代理直连对照和全量回环结果。

## 首批出站

`gost-relay` 走原生 Rust 的 GOST relay v1 CONNECT。默认桌面构建开启，精简构建可加 `--features gost-relay`。已有的 `ss` 节点使用 `plugin: gost-plugin` 时仍走 Shadowsocks。

```yaml
proxies:
  - name: relay
    type: gost-relay
    server: relay.example.org
    port: 443
    tls: true
    sni: relay.example.org
    username: example
    password: change-me
    udp: true
  - name: blocked
    type: reject

rules:
  - DOMAIN-SUFFIX,example.invalid,blocked
  - MATCH,relay
```

- 传输顺序为 TCP、可选 TLS、可选 WebSocket、可选 smux v1。开启 `ws: true` 时，默认路径为 `/ws`，可用 `ws-opts.path` 和 `ws-opts.headers` 覆盖。`mux: true` 为每次拨号建立单流 smux 会话。
- 用户名和密码各限 255 字节。明文传输会直接发送凭据。支持 `sni`、`name-cert-verify`、`skip-cert-verify`、`fingerprint`（SHA-256 证书指纹）及 `client-fingerprint`。双向 TLS 只接受内联 PEM，未接入证书文件及热重载。
- `forward: true` 省略地址，交给服务端预设目标。UDP 默认关闭，开启后每条连接绑定一个已解析的目标，数据报通过同一条 TCP 传输栈发送。TCP 和 UDP 都经过配置的 `dialer-proxy`。
- GOST 服务端可能在第一批下行数据到达时才返回 CONNECT 状态。拨号完成只代表请求已发出，首次读取会校验版本和状态。节点无法解析时，宽松模式保留不可用节点，避免丢失名称后流量转为直连。
- `type: reject` 保留自定义名称，沿用内置 REJECT 的拒绝行为。

### 验证

本批以 GOST v3.3.0 的 `relay+tcp`、`relay+ws`、`relay+tls`、`relay+mws` 和 `relay+mwss` 分别验证用户名密码认证、TCP 回显和多次 UDP 收发。测试使用本地自签证书。另用完整的 rill 进程从 mixed 端口经 SOCKS5 访问 TCP 和 UDP 回显服务，确认 `relay+tcp` 与 `relay+mwss` 都能传输数据并拒绝错误密码。上面的 YAML 示例已通过 rill 严格模式和 mihomo v1.19.36 的配置检查。转发模式检查了请求字节。尚未对双向 TLS、证书固定和转发模式做真实服务端互通测试。

```sh
cargo test -p rill-proxy --lib gost_relay
cargo test -p rill-config --test config_test gost_relay
cargo test -p rill-config --no-default-features --test config_test gost_relay
GOST_BIN="$(command -v gost)" cargo test -p rill-proxy --test gost_plugin_integration -- --nocapture
```

[首批性能对照](benchmarks/protocols-2026-12.md)记录了相同机器、相同配置下的直连和 VLESS 测量。

## 第二批和第三批出入站

默认桌面构建中，`listener-server` 提供下列八种命名入站，`naive` 提供 Naive 出站。精简构建可以单独开启。和已有的命名监听器一样，变更监听参数需要重启。下例把两个回环端口交给同一套规则，固定转发的目标也参与规则匹配。

```yaml
listeners:
  - name: local-forward
    type: tunnel
    listen: 127.0.0.1
    port: 18080
    network: [tcp, udp]
    target: "127.0.0.1:8080"
  - name: local-vless
    type: vless
    listen: 127.0.0.1
    port: 18443
    users:
      - username: example
        uuid: 9b2e0d8a-0000-4000-8000-00000000b1e5
rules:
  - IN-NAME,local-forward,DIRECT
  - IN-USER,example,DIRECT
  - MATCH,REJECT
```

VLESS 明文示例仅用于本机测试。对外服务前请换掉示例凭据，并配置 TLS。证书和私钥通过 `certificate` 和 `private-key` 传入内联 PEM，证书链按叶证书在前排列。配置校验时检查证书和私钥是否匹配。暂不支持从文件读取、客户端证书、ECH、REALITY、WS、gRPC 或 XHTTP 入站。

| 命名入站 | 已验证范围 | 限制 |
|---|---|---|
| `tunnel` | 固定 `target`，TCP 和 UDP 可同端口，也可只开 UDP | `network` 必填。上游的 `proxy` 和 `rule` 覆盖项暂不支持，可用 `IN-NAME` 分流 |
| `vless` | UUID 认证，明文和 TLS，TCP、普通 UDP、mihomo 默认 XUDP | 无附加数据的请求。XUDP 支持会话 0 的 New/Keep 数据帧，暂不支持完整 Mux.Cool、Vision、packetaddr |
| `vmess` | AEAD 请求头、UUID 认证、TCP、普通 UDP、单会话 XUDP、分块长度掩码和全局填充，外层 TLS 可选 | 仅支持 `alterId: 0`，数据加密支持 AES-128-GCM 和 ChaCha20-Poly1305。拒绝明文数据、旧版认证和 `authenticated-length`。每个方向最多 65,536 条加密记录 |
| `trusttunnel` | TLS、HTTP/2 CONNECT、逐流 Basic 鉴权、`_check` 和 `_udp2` 多来源数据报 | `users` 采用用户名和密码列表。可省略 `network` 或设置为 `[tcp]`。暂不支持 QUIC 和 ICMP |
| `trojan` | `users: [{username: alice, password: …}]`，TLS、TCP、多目标 UDP | 默认要求 TLS。只有显式 `allow-insecure: true` 才允许明文 |
| `anytls` | `users: {alice: password}`，TLS、TCP、多路流和 UDP-over-TCP v2 | 同样要求 TLS 或显式允许明文。使用默认客户端填充，暂不下发自定义 `padding-scheme` |
| `snell` | `psk`，v3、v4（默认）、v5、v6 的 TCP 与 UDP，v6 支持默认和 `unshaped` 两种模式 | UDP 需 `udp: true`。v6 密钥长 12–255 字节。暂不支持 v1/v2、复用命令、simple-obfs、`unsafe-raw`。每个监听器保留最近 4096 个已认证连接的盐值用于重放检查 |
| `naive` | TLS、HTTP/2 CONNECT、逐流 Basic 鉴权、填充类型 1、UDP-over-TCP v1/v2 | `users` 采用用户名和密码列表。可省略 `network` 或设置为 `[tcp]`。暂不支持 HTTP/1.1 或 QUIC |

上述入站共用 `IN-NAME`、`IN-TYPE`、`IN-PORT` 和路由统计。带用户名的 VMess、VLESS、Trojan、AnyTLS、TrustTunnel 与 Naive 还能使用 `IN-USER`。Snell 客户端标识不作为已认证用户名。TCP 连接、复用子流和 UDP 流分别按监听器的 `max-connections` 限制，默认 256，0 表示无限。UDP 闲置超时由 `udp-timeout` 控制，默认 60 秒。UDP 队列满时丢包。

VMess 入站的 `users` 支持 `username`、`uuid` 和可选的 `alterId: 0`。服务端允许 120 秒时钟偏差，每个监听器在两倍偏差窗口内保留已验证的认证 ID。达到 262,144 个时拒绝新握手，直到有记录过期。TrustTunnel 的 UDP 关联由同一条 HTTP/2 流上的来源地址与目标地址区分，来源字段不会替代路由元数据中的真实客户端地址。

```yaml
listeners:
  - name: local-vmess
    type: vmess
    listen: 127.0.0.1
    port: 18081
    users:
      - username: alice
        uuid: 9b2e0d8a-0000-4000-8000-00000000b1e5
        alterId: 0
rules:
  - IN-USER,alice,DIRECT
  - MATCH,REJECT
```

### Naive 出站

```yaml
proxies:
  - name: example-naive
    type: naive
    server: proxy.example.org
    port: 443
    protocol: https
    username: example
    password: change-me
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
rules:
  - MATCH,example-naive
```

TLS 使用服务器名称或显式 `sni` 校验证书。私有 CA 可以用 `ca` 添加 PEM。多个 CONNECT 共享 HTTP/2 会话，健康检查与业务连接使用不同会话。支持 `dialer-proxy`。UDP 要同时打开两个开关，缺省版本是 1。当前不支持 QUIC、自定义请求头、超时、ECH 或 `skip-cert-verify`。不兼容的节点在宽松模式下保留原名并拒绝拨号。

### 复现验证

```sh
cargo build --locked --release -p rill-app
cargo test -p rill-listener --lib server::
cargo test -p rill-config --test config_test -- naive_node named_server
cargo test -p rill-proxy --no-default-features --features naive --lib naive
cargo test -p rill-proxy --no-default-features --features vmess-server --lib vmess
python3 -B tests/named_inbound_interop.py --mihomo /path/to/mihomo
```

脚本只在回环地址启动临时进程，使用 OpenSSL 生成临时证书。固定转发直接访问 rill，其他入站通过 mihomo v1.19.36 的 SOCKS5 端口验证。rill 服务端按入站名称、类型或已认证的用户名放行，最后一条规则为 `MATCH,REJECT`。VLESS、VMess、Trojan、AnyTLS、Snell、TrustTunnel 和 Naive 均交换角色复测 TCP 与 UDP。反向测试核对 SOCKS5 UDP 回复地址和载荷，TrustTunnel 另用两个客户端同时访问相同目标并逆序回包。Naive 验证 HTTP/2 互通、错误密码拒绝及两种 UDP 封装。VMess 分别测试自动选密与普通 UDP、TLS 加 ChaCha20-Poly1305 与全局填充和 XUDP。普通 VLESS UDP、Trojan 同一连接访问多个目标、TrustTunnel 同一 UDP 流上两个来源的回复隔离使用 Rust 回环测试。性能结果见[分协议测量](benchmarks/protocols-2026-12.md)。


明文 VLESS 早期偶发首个 TCP 请求超时。mihomo 在 `tunnel.OnRunning()` 之前就会监听端口。脚本改用单独的直连回显确认路由已就绪，被测代理的真实请求仅执行一次。改动后 macOS arm64 的组合 Release 版连续 5 轮通过，每轮 19 项。临时端口从释放套接字到子进程正式绑定之间仍有竞争窗口。
