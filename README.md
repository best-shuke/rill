# rill

用 Rust 写的代理内核，兼容 [mihomo](https://github.com/MetaCubeX/mihomo)（Clash Meta）的配置和控制接口，是 [FlowBar](https://github.com/best-shuke/FlowBar) 的内核。

目标是在 FlowBar 的用法下和 mihomo 效果一致，同时更轻、更快：

- **配置兼容**：支持常见的 mihomo YAML、策略组、规则、DNS 和 providers，迁移前可用 `-t --compat-report` 检查已知差异。
- **TUN 接管全部流量**：macOS、Linux、Windows，行为对齐 mihomo 的 `tun` 段。
- **轻量**：在 [0.2.0 的 3479 条规则测试](CHANGELOG.md)中，空闲 RSS 为 18.7 MB，同机 mihomo 为 40 MB。
- **快**：Linux TUN 在指定工作负载下的多连接并发吞吐是 mihomo `system` 栈的 2.4–2.6 倍（[基准](docs/benchmarks/tun-inbound-2026-10.md)）。

## 状态

早期开发中。已经可用：

- 出站：Shadowsocks（含 2022）、VMess、VLESS（Vision / Reality）、Trojan、Hysteria2、AnyTLS、Snell、HTTP、SOCKS5、GOST Relay、Naive（HTTPS / HTTP/2）、SSR、Hysteria、TUIC、Mieru、Sudoku、Direct、DNS、Reject、Rematch
- 可选出站包含 TrustTunnel、ShadowQUIC、SSH、WireGuard、MASQUE、OpenVPN、ZeroTier、EasyTier 和实验性 Tailscale
- 策略组：select、url-test、fallback、load-balance、relay，以及 `dialer-proxy` 链
- 规则：DOMAIN 系列、GEOIP、GEOSITE、IP-ASN、RULE-SET、逻辑规则、SUB-RULE、进程规则等
- DNS：fake-ip、DoH、DoT、nameserver-policy、fallback-filter、hosts
- 入站：mixed / HTTP / SOCKS5、TProxy、Redir、TUN、固定端口转发、VMess、VLESS、Trojan、Snell、AnyTLS、Naive、TrustTunnel（HTTP/2）、Hysteria2、Hysteria2 Realm、TUIC、Mieru、Sudoku，另可选 Shadowsocks 和 ShadowQUIC
- REST API：mihomo 兼容的 `/proxies`、`/configs`、`/version` 等

全局 TUN 已支持默认路由变化、路由排除和 TCP / UDP DNS 劫持。IPv6 和严格路由的支持范围见 [TUN 平台说明](docs/tun.md)。GEOIP 支持 `geoip.metadb` 和 `geodata-mode: true` 下的 `GeoIP.dat`。

[运行诊断和验收方法](docs/desktop-diagnostics.md)涵盖配置检查、需要重启的变更、连接耗时、失败分类和回归测试。[协议覆盖清单与互通测试](docs/mihomo-protocols.md)列出各协议的可选功能与限制。使用 `cargo build --locked --release -p rill-app --features mihomo-protocols` 构建协议互通测试版。该版本含 LGPL 的 EasyTier 和实验性 Tailscale。Tailscale 的上游库仍有安全风险，请勿用于生产。

和 mihomo 的已知差异见 [docs/migration-from-go-mihomo.md](docs/migration-from-go-mihomo.md)。

## 构建

需要 Rust 1.89+、cmake 和 C++ 编译器（BoringSSL）。

```sh
cargo build --release
./target/release/rill -f config.yaml        # 运行
./target/release/rill -f config.yaml -t     # 只检查配置
./target/release/rill-cli status            # 控制正在运行的 rill
```

测试和提交前检查见 [CLAUDE.md](CLAUDE.md) 的 Regression Bar 一节。

## 来源与许可

rill 派生自 [meow-rs](https://github.com/meow-rs/meow-rs)（MIT），从它的 `62525d4` 起独立开发。MIT 许可证，见 [LICENSE](LICENSE)；来源和第三方组件说明见 [NOTICE](NOTICE)。
