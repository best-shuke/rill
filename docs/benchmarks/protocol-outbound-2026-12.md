# AnyTLS 和 TrustTunnel 出站性能复测，2026-12-29

本轮基线是[上轮优化后](protocol-tuning-2026-12.md)的 rill。上轮四轮基准中，AnyTLS 出站在 1 MiB、64 MiB 分别落后 mihomo 14.1%、11.5%，TrustTunnel 出站 64 MiB 落后 11.0%。

Apple M4，macOS 15.6 arm64，Rust 1.98.1，mihomo v1.19.36。两版 rill 均用 `mihomo-protocols` 和默认工作线程数。测量基于单机 IPv4 回环，所有版本先各自预热。两种出站共用各自协议的 mihomo 服务端，TrustTunnel 用 HTTP/2。吞吐计入上传和回显字节，取各轮 Gbit/s 的中位数。四轮全量和十二轮三版本对照独立进行，判断改动收益时优先参考后者。结果不代表广域网、移动设备或多用户并发环境。

## 改动

- [AnyTLS 接收](../../crates/rill-proxy/src/anytls_adapter.rs)在建立 TCP 流时取得独占读取权限。读取直接写入当前调用方的缓冲区，移除了每次读取时分配的异步任务对象和临时数组。旧实现会沿用上一次等待时的容量，重新轮询时调用方缩小缓冲区可能触发 panic。[分段读取](../../crates/rill-anytls/src/session/stream_reader.rs)现在移动 `Bytes` 的起点，读完后释放引用。
- [AnyTLS 发送](../../crates/rill-anytls/src/session/writer.rs)先取得有界队列的许可，再将 TCP 帧头和借用的载荷一起编码，减少一次完整载荷复制。会话仍然只有一个写任务，保留填充、显式刷新、背压和 FIN 顺序。UDP 的消息边界保持不变。
- [TrustTunnel HTTP/2](../../crates/rill-proxy/src/trusttunnel/protocol/http2.rs)把单流接收窗口从 128 KiB 调到 1 MiB，把单次提交上限从 16 KiB 调到 64 KiB。写入仍受实际可用额度限制，h2 库按协商的最大帧长度分帧。连接接收窗口保持 2 MiB，发送缓冲配置保持 128 KiB。慢读时单个流可占用更多接收额度，这是需要关注的内存和多流公平性取舍。

### TrustTunnel 参数对照

先在仅启用 `listener-mixed,anytls,trusttunnel,trojan` 的实验构建中进行三组各六轮的交替试验。每组使用同一个实验二进制切换两个参数，运行中的 mihomo 作为第三个对照。下表只用于解释参数选择，每行在同一组内比较，成绩单位为 Gbit/s。实验用的参数开关没有进入发布构建。

| 64 MiB 负载 | 对照 | 候选 | 同场 mihomo |
|---|---:|---:|---:|
| 固定 16 KiB 提交，窗口 128 KiB → 1 MiB | 12.008 | 12.565 | 14.116 |
| 固定 64 KiB 提交，窗口 128 KiB → 1 MiB | 13.277 | 15.246 | 13.916 |
| 固定 1 MiB 窗口，提交 16,375 → 65,536 字节 | 12.493 | 15.082 | 14.033 |

## 正式构建十二轮对照

[原始计时](protocol-outbound-paired-2026-12.csv)覆盖三种二进制全部六种排列，每种顺序两次。胜出轮数按同一轮比较，百分比分别以旧版和 mihomo 为分母。

| 路径 | 负载 | 旧版 | 新版 | mihomo | 较旧版 | 较 mihomo | 胜过 mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| anytls-out | 4 KiB × 10,000 | 1.080 | 1.095 | 1.108 | +1.4% | -1.1% | 2/12 |
| anytls-out | 1 MiB × 10 | 13.864 | 15.882 | 16.125 | +14.6% | -1.5% | 5/12 |
| anytls-out | 64 MiB | 16.963 | 19.525 | 17.124 | +15.1% | +14.0% | 11/12 |
| trusttunnel-out | 4 KiB × 10,000 | 0.969 | 0.973 | 0.959 | +0.4% | +1.5% | 12/12 |
| trusttunnel-out | 1 MiB × 10 | 10.422 | 12.166 | 10.809 | +16.7% | +12.6% | 12/12 |
| trusttunnel-out | 64 MiB | 11.695 | 14.784 | 13.065 | +26.4% | +13.2% | 12/12 |

四项大包测试里，新版都在十二轮中逐轮超过旧版。TrustTunnel 三档均连续十二轮超过 mihomo。1 MiB 测试里 mihomo 最后一轮出现 1.40 Gbit/s 的低值，原始计时全部保留。即使只看前十一轮，该项也是新版每轮更快。

AnyTLS 的 64 MiB 连续传输有十一轮胜过 mihomo。1 MiB 的十次短传输仍有七轮落后，4 KiB 的一万次串行往返有十轮落后。4 KiB 每次请求与回显共 8,192 字节，按吞吐中位数折算，新版约 59.8 微秒，mihomo 约 59.2 微秒。未改变默认工作线程数或取消刷新确认。

## 完整矩阵复测

[TCP 四轮计时](protocol-outbound-tcp-2026-12.csv)使用独立的两版本轮换，15 种协议各测两个方向和三档负载。新版有 **62/90** 项的中位数高于 mihomo，其中 53 项四轮全胜。剩余 28 项中，有 20 项四轮全负。全部 90 项中有 13 项差距在 ±2% 以内。表中上轮数据取自[此前的四轮矩阵](protocol-tuning-tcp-2026-12.csv)。未改动路径的排名变化可能来自运行环境波动，不能归因于此次优化。

| 负载 | 上轮领先 | 本轮领先 | 本轮四轮均落后 |
|---|---:|---:|---:|
| 4 KiB × 10,000 | 13/30 | 13/30 | 17/30 |
| 1 MiB × 10 | 27/30 | 27/30 | 1/30 |
| 64 MiB | 22/30 | 22/30 | 2/30 |

下表列出本次改动的两条出站，以及其他在本轮中位数落后的路径。每格为 rill 相对 mihomo 的吞吐变化。完整逐轮胜负可用文末的 `--gaps` 重算。

| 路径 | 4 KiB × 10,000 | 1 MiB × 10 | 64 MiB |
|---|---:|---:|---:|
| anytls-out | -0.9% | -0.1% | +26.2% |
| trusttunnel-out | +0.5% | +13.3% | +21.4% |
| http-in | -1.4% | +5.4% | -7.4% |
| vless-out | -5.7% | +10.2% | -4.0% |
| trojan-out | -5.5% | +18.9% | -0.6% |
| vless-in | -5.3% | +10.1% | -3.7% |
| trojan-in | -5.1% | +8.2% | -1.9% |
| mieru-in | +17.9% | +4.2% | -5.0% |
| hysteria2-in | -4.3% | +6.3% | +5.1% |
| socks5-out | -4.3% | +3.8% | +21.3% |
| ss-in | -4.2% | +1.3% | -0.9% |
| tuic-in | -4.0% | +7.4% | -0.7% |
| mieru-out | +17.6% | -3.9% | +4.2% |
| http-out | -3.4% | +7.0% | +4.5% |
| vmess-in | -3.2% | +15.2% | +9.6% |
| anytls-in | -2.6% | +6.6% | +35.7% |
| ss-out | -2.5% | +12.6% | +10.1% |
| socks5-in | -2.2% | +4.2% | +13.1% |
| snell-in | -1.5% | +31.1% | +19.0% |
| vmess-out | -1.5% | +13.9% | +7.6% |
| sudoku-in | +12.2% | -1.0% | +6.1% |

上轮有三项落后超过 10%，本轮为零。落后超过 2% 的从 22 项降到 18 项。领先总数保持 62 项，AnyTLS 出站 64 MiB 和 TrustTunnel 出站两档大包由落后变为领先。Trojan 出站 64 MiB、HTTP 入站 64 MiB 和 Sudoku 入站 1 MiB 的中位数由领先变为落后，三者的转发代码本轮均未调整。HTTP 入站的差距最大，但四轮各赢两轮。

两次完整矩阵的八轮都落后的有 16 项。其中 15 项是 4 KiB 串行请求，VLESS 和 Trojan 的两个方向本轮均落后约 5% 至 6%。剩余一项是 Mieru 入站 64 MiB，连续两次落后约 5%。

[UDP 四轮计时](protocol-outbound-udp-2026-12.csv)使用 14 种协议、两个方向、两种长度，每轮每种长度测 1,000 次请求和回显。P50 和 P95 分别有 55/56 项低于 mihomo，各有 54 和 44 项四轮全胜。两项落后都出现在未修改的 TrustTunnel 入站，64 字节 P95 高 0.96%，900 字节 P50 高 0.07%。上轮这两项都较快，不能推断此次出站改动造成了退化。

表中每格依次为 rill 和 mihomo 的往返时间，单位为微秒，越低越好。

| 路径 | 64 字节 P50 | 64 字节 P95 | 900 字节 P50 | 900 字节 P95 |
|---|---:|---:|---:|---:|
| anytls-out | 61.854 / 69.063 | 71.312 / 77.146 | 63.990 / 70.594 | 73.916 / 79.520 |
| trusttunnel-in | 72.271 / 72.375 | 83.354 / 82.562 | 74.917 / 74.864 | 86.228 / 87.666 |
| trusttunnel-out | 72.219 / 73.927 | 82.938 / 84.688 | 75.521 / 75.927 | 87.834 / 88.500 |

## 单代理直连对照

[六轮附加测试](protocol-outbound-control-2026-12.csv)沿用同一 SOCKS5 客户端与回显服务。`direct` 路径只有一个代理进程，使用混合端口和 `MATCH,DIRECT`。其余路径经过两个代理进程，固定其中一端为 mihomo。该对照用于检查代理链路长度对结果的影响，不计入 90 项矩阵。

| 路径 | 负载 | 旧版 | 新版 | mihomo | 较旧版 | 较 mihomo | 胜过 mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| direct | 4 KiB × 10,000 | 2.079 | 2.070 | 2.079 | -0.5% | -0.5% | 2/6 |
| direct | 1 MiB × 10 | 42.625 | 42.606 | 38.575 | 约 0% | +10.4% | 6/6 |
| direct | 64 MiB | 49.627 | 50.071 | 49.371 | +0.9% | +1.4% | 3/6 |
| socks5-in | 4 KiB × 10,000 | 1.323 | 1.321 | 1.348 | -0.1% | -2.0% | 0/6 |
| socks5-in | 1 MiB × 10 | 26.823 | 27.277 | 25.847 | +1.7% | +5.5% | 6/6 |
| socks5-in | 64 MiB | 36.452 | 36.100 | 32.416 | -1.0% | +11.4% | 5/6 |
| socks5-out | 4 KiB × 10,000 | 1.319 | 1.318 | 1.365 | -0.1% | -3.4% | 0/6 |
| socks5-out | 1 MiB × 10 | 27.146 | 27.076 | 25.880 | -0.3% | +4.6% | 6/6 |
| socks5-out | 64 MiB | 38.143 | 40.861 | 31.747 | +7.1% | +28.7% | 3/6 |
| trojan-out | 4 KiB × 10,000 | 1.220 | 1.223 | 1.295 | +0.2% | -5.6% | 0/6 |
| trojan-out | 1 MiB × 10 | 14.841 | 15.086 | 12.394 | +1.7% | +21.7% | 6/6 |
| trojan-out | 64 MiB | 27.264 | 25.821 | 23.882 | -5.3% | +8.1% | 4/6 |
| http-in | 4 KiB × 10,000 | 1.321 | 1.321 | 1.349 | 约 0% | -2.1% | 0/6 |
| http-in | 1 MiB × 10 | 27.944 | 27.807 | 26.452 | -0.5% | +5.1% | 6/6 |
| http-in | 64 MiB | 38.802 | 39.782 | 35.816 | +2.5% | +11.1% | 5/6 |
| vless-out | 4 KiB × 10,000 | 1.216 | 1.214 | 1.292 | -0.2% | -6.0% | 0/6 |
| vless-out | 1 MiB × 10 | 14.270 | 13.964 | 12.610 | -2.1% | +10.7% | 6/6 |
| vless-out | 64 MiB | 23.996 | 23.358 | 23.888 | -2.7% | -2.2% | 1/6 |

单代理直连的 4 KiB 吞吐只差约 0.5%。加入第二个代理后，即使不加密，两条 SOCKS5 路径也落后 2.0% 和 3.4%，Trojan 和 VLESS 出站落后 5.6% 和 6.0%。六条对照路径的新版小包吞吐与旧版差距均不到 1%。这些数据表明差距随链路变化，尚不能定位到某个系统调用或调度环节。

HTTP 入站 64 MiB 在这个对照中比旧版高 2.5%，比 mihomo 高 11.1%，未复现完整矩阵中的落后。相同负载下，Trojan 和 VLESS 出站在六轮中各有五轮低于旧版。为检查这种变化是否持续，又交换两条路径的执行顺序，[独立复测十二轮](protocol-outbound-repeat-2026-12.csv)。

| 路径 | 负载 | 旧版 | 新版 | mihomo | 较旧版 | 较 mihomo | 胜过 mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| vless-out | 4 KiB × 10,000 | 1.226 | 1.218 | 1.292 | -0.6% | -5.7% | 1/12 |
| vless-out | 1 MiB × 10 | 14.395 | 14.286 | 12.582 | -0.8% | +13.5% | 12/12 |
| vless-out | 64 MiB | 23.772 | 22.812 | 24.347 | -4.0% | -6.3% | 1/12 |
| trojan-out | 4 KiB × 10,000 | 1.227 | 1.221 | 1.279 | -0.5% | -4.6% | 0/12 |
| trojan-out | 1 MiB × 10 | 15.087 | 15.108 | 12.603 | +0.1% | +19.9% | 12/12 |
| trojan-out | 64 MiB | 25.647 | 25.534 | 23.773 | -0.4% | +7.4% | 10/12 |

追加十二轮里，Trojan 出站 64 MiB 较旧版低 0.4%，未复现六轮时 5.3% 的降幅。VLESS 出站 64 MiB 较旧版低 4.0%，其中九轮低于旧版，较 mihomo 低 6.3%。两次对照中 VLESS 都有下降，应视为尚未解决的回退。此次没有修改 VLESS 的转发代码，现有试验不能确定原因。1 MiB 的 VLESS 和 Trojan 出站则均连续十二轮领先 mihomo。

## 正确性与构建

- 回归覆盖 AnyTLS 取消后换用更小的读取缓冲区、空帧、短读、队列背压、部分写入时关闭和连接泄漏。TrustTunnel 新增两条并发流共用一条 HTTP/2 连接，每条流发送 2 MiB 加 37 字节并校验回显。
- 官方 TrustTunnel 端点的 HTTP/2、HTTP/3 测试通过，涵盖慢写隔离、连接重置、半关闭和认证失败。与 mihomo 的命名入站互通脚本通过 31 组检查，包含 AnyTLS 和 TrustTunnel 两个方向的 TCP、UDP 收发。
- 发布构建大小从 36,437,648 字节变为 36,421,072 字节。测量前后均校验下列文件的 SHA-256。

| 文件 | SHA-256 |
|---|---|
| 新版 rill | `225a0b6ec369db3dd1f69e7180c882c7941784adf36c424324ccc887f7cf8b97` |
| mihomo | `ab7097e9c93227b6f60db8640b3a5057d87e6120ccaaced8f3a4f2381569618d` |
| 上轮 rill | `8170a34d0324b8e9401f9f671db4a57fb6ec7273ae4ed2f56a2875cf020cb95f` |
| throughput_interleaved | `433b51eb6e882fd3a5f6a59ced620c271df89f5abc4c1579229c8dc0df6baffd` |

## 复现

可以直接用仓库中的 CSV 校验顺序并重算各项结果。

```sh
python3 -B bench/protocol_summary.py --baseline docs/benchmarks/protocol-outbound-paired-2026-12.csv
python3 -B bench/protocol_summary.py --baseline docs/benchmarks/protocol-outbound-control-2026-12.csv
python3 -B bench/protocol_summary.py --baseline docs/benchmarks/protocol-outbound-repeat-2026-12.csv
python3 -B bench/protocol_summary.py docs/benchmarks/protocol-outbound-tcp-2026-12.csv
python3 -B bench/protocol_summary.py --gaps docs/benchmarks/protocol-outbound-tcp-2026-12.csv
python3 -B bench/protocol_summary.py docs/benchmarks/protocol-outbound-udp-2026-12.csv
python3 -B bench/protocol_summary.py --gaps docs/benchmarks/protocol-outbound-udp-2026-12.csv
```

实测前保存旧版 rill，设置 `RILL_BEFORE` 和 `MIHOMO_BIN` 指向对应的可执行文件。使用空的新目录，不要与其他编译或跑分任务同时运行。

```sh
cargo build --locked --release -p rill-app --features mihomo-protocols
cargo build --locked --release -p rill-bench --example throughput_interleaved
python3 -B tests/named_inbound_interop.py --mihomo "$MIHOMO_BIN"
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --paths anytls-out trusttunnel-out --rounds 12 --output target/outbound-paired
python3 -B bench/protocol_udp.py --mihomo "$MIHOMO_BIN" --output target/outbound-udp.csv
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --rounds 4 --output target/outbound-matrix
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --paths direct socks5-in socks5-out trojan-out http-in vless-out --rounds 6 --output target/outbound-control
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --paths vless-out trojan-out --rounds 12 --output target/outbound-repeat
```
