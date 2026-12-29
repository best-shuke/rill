# 从落后项定位到复测，2026-12-29

后续的 [AnyTLS 和 TrustTunnel 出站复测](protocol-outbound-2026-12.md) 使用本页新版 rill 作为基线。

Apple M4，macOS 15.6 arm64，Rust 1.98.1，rill 0.2.2 工作区构建，mihomo v1.19.36。除工作线程对照外，基准测试均使用单机 IPv4 回环、默认线程数、预热后的进程和相同的 mihomo 对端。入站替换服务端，出站替换客户端。测试包括 15 种协议的 TCP 和其中 14 种的 UDP，未覆盖其余协议、VPN、广域网、丢包或多用户并发。

## 改动前的差距

[原始 TCP 数据](protocol-final-2026-12.csv)中，90 项有 36 项的 rill 吞吐中位数较低，其中 27 项四轮都较低。按落后比例排序，前七项全部集中在 ShadowQUIC 入站和 Sudoku 双向，原先每项都连输四轮。最大的差距是 ShadowQUIC 入站 64 MiB 的 40.60%，其次是 Sudoku 出站和入站 64 MiB 的 37.67% 和 36.23%。

| TCP 负载 | 中位数落后 | 四轮均落后 | 计时方式 |
|---|---:|---:|---|
| 4 KiB × 10,000 | 21/30 | 18/30 | 同一连接逐次发出请求并等回显 |
| 1 MiB × 10 | 6/30 | 5/30 | 十次独立传输，累加连接建立后的传输时间 |
| 64 MiB | 9/30 | 4/30 | 一次持续传输，读写并行 |

[原始 UDP 数据](protocol-udp-2026-12.csv)中，P50 有 3/56 项落后，P95 有 1/56 项落后。最大差距是 TrustTunnel 出站 900 字节的 P50，比 mihomo 多约 0.83 微秒。

## 改动与证据

- **ShadowQUIC 入站**。macOS 采样显示发送路径的 `sendmsg` 开销较高。独立的 Quinn 回显实验未观察到丢包。64 MiB 下，默认配置约 2.38 Gbit/s，将接收缓冲调到 2 MiB、改用 BBR、调整流接收窗口分别约为 2.36、2.35、2.23 Gbit/s。省略重复源地址信息后约为 4.23 Gbit/s。这些短测只用来选择改动，正式成绩使用下表中的完整内核。[套接字适配器](../../crates/rill-proxy/src/shadowquic/bound.rs)仅在 macOS 明确绑定 IP 且发送源 IP 与它相同时省略该字段。通配地址、其他源 IP、ECN、分段、接收和唤醒逻辑均由 Quinn 处理。
- **Sudoku 双向**。每个字节对应四条线索。[查表编码](../../crates/rill-proxy/src/sudoku/table.rs)预先打包共享线索，按密钥建立索引，批量生成随机选择值。[记录处理](../../crates/rill-proxy/src/sudoku/record.rs)按四字节分组连续解码，跨读取边界、填充和 ASCII 转义仍可逐条处理。记录加解密复用仓库已有的 BoringSSL AEAD 封装。测试覆盖两套布局、全部编码与旋转、非唯一解、分片、填充和密钥轮换。性能配置为 `prefer_entropy`、ChaCha20-Poly1305、纯下行，关闭 HTTP 掩码。这组数据只能归因于整组改动。

## 三版本交替实测

[六轮原始计时](protocol-tuning-paired-2026-12.csv)按六种排列分别测一次。吞吐量计入请求和回显字节，每轮先将字节数除以秒数，再取六轮吞吐量中位数，单位 Gbit/s。两列变化分别以同场旧版 rill 和 mihomo 为分母。胜出轮数按同一轮直接比较。ShadowQUIC 出站用于观察未改动路径的波动。

| 路径 | 负载 | 旧版 rill | 新版 rill | mihomo | 较旧版 | 较 mihomo | 胜过 mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| shadowquic-in | 4 KiB × 10,000 | 0.655 | 0.812 | 0.764 | +24.0% | +6.3% | 6/6 |
| shadowquic-in | 1 MiB × 10 | 2.209 | 4.049 | 3.469 | +83.3% | +16.7% | 6/6 |
| shadowquic-in | 64 MiB | 2.263 | 4.179 | 3.741 | +84.6% | +11.7% | 6/6 |
| sudoku-out | 4 KiB × 10,000 | 0.433 | 0.501 | 0.444 | +15.9% | +12.8% | 6/6 |
| sudoku-out | 1 MiB × 10 | 1.267 | 2.057 | 1.813 | +62.4% | +13.4% | 6/6 |
| sudoku-out | 64 MiB | 1.456 | 2.350 | 2.314 | +61.4% | +1.6% | 3/6 |
| sudoku-in | 4 KiB × 10,000 | 0.437 | 0.499 | 0.441 | +14.2% | +13.2% | 6/6 |
| sudoku-in | 1 MiB × 10 | 1.371 | 1.908 | 2.022 | +39.1% | -5.6% | 2/6 |
| sudoku-in | 64 MiB | 1.469 | 2.338 | 2.357 | +59.1% | -0.8% | 1/6 |
| shadowquic-out | 4 KiB × 10,000 | 0.824 | 0.831 | 0.776 | +0.9% | +7.0% | 6/6 |
| shadowquic-out | 1 MiB × 10 | 4.120 | 4.109 | 3.437 | -0.3% | +19.5% | 6/6 |
| shadowquic-out | 64 MiB | 4.560 | 4.572 | 3.795 | +0.3% | +20.5% | 6/6 |

改动直接覆盖的九项中，旧版每项都六轮落后于 mihomo，新版每项都六轮快于旧版。新版有七项的中位数超过 mihomo，其中六项六轮全胜。Sudoku 出站 64 MiB 只赢了三轮，约 1.6% 的优势无法证明稳定领先。Sudoku 入站的两档大包虽然提速 39.1% 和 59.1%，仍分别落后 5.6% 和 0.8%。未更改的 ShadowQUIC 出站三档相对旧版均在 1% 以内。

## 全部测试路径复测

[四轮 TCP 复测](protocol-tuning-tcp-2026-12.csv)单独比较新版与 mihomo，采用 AB、BA 交替顺序。中位数领先的项目从 54/90 变成 **62/90**，其中 52 项四轮全胜。有 10 项从落后变为领先，2 项从领先变为落后。相对差距在 ±2% 以内的有 12 项。两次全量测试的环境会有波动，改动收益以同场三版本比较为准。

| 负载 | 基线领先 | 复测领先 | 复测四轮均落后 |
|---|---:|---:|---:|
| 4 KiB × 10,000 | 9/30 | 13/30 | 15/30 |
| 1 MiB × 10 | 24/30 | 27/30 | 1/30 |
| 64 MiB | 21/30 | 22/30 | 4/30 |

四轮复测中，ShadowQUIC 入站的三个项目领先 9.2% 至 18.2%，Sudoku 双向的六个项目领先 0.2% 至 26.1%。其中 Sudoku 入站的 1 MiB、64 MiB 两项与三版本测试的排名相反，尚不能认定大包稳定领先。另外有两项从领先转为落后，分别是 VLESS 出站和 TUIC 入站 64 MiB，差距均小于 2%。

下表是复测仍落后的全部 28 项，按复测差距从大到小排列。20 项四轮都落后，其中 16 项在两次测试的八轮中都落后。后者有 14 项是 4 KiB 请求，另外两项分别是 AnyTLS 出站 1 MiB 和 TrustTunnel 出站 64 MiB。负值代表 rill 吞吐较低。小样本的胜负次数只能反映复现情况。

| 路径 | 负载 | 基线相对 mihomo | 复测相对 mihomo | 基线落后轮数 | 复测落后轮数 |
|---|---|---:|---:|---:|---:|
| anytls-out | 1 MiB × 10 | -13.3% | -14.1% | 4/4 | 4/4 |
| anytls-out | 64 MiB | -3.8% | -11.5% | 3/4 | 4/4 |
| trusttunnel-out | 64 MiB | -11.0% | -11.0% | 4/4 | 4/4 |
| ss-in | 4 KiB × 10,000 | -3.4% | -5.8% | 4/4 | 4/4 |
| trojan-in | 64 MiB | -1.5% | -5.7% | 2/4 | 4/4 |
| trojan-in | 4 KiB × 10,000 | -4.7% | -5.7% | 4/4 | 4/4 |
| mieru-in | 64 MiB | -4.4% | -5.0% | 3/4 | 4/4 |
| hysteria2-in | 4 KiB × 10,000 | -4.5% | -4.6% | 4/4 | 4/4 |
| tuic-in | 4 KiB × 10,000 | -1.9% | -4.6% | 3/4 | 4/4 |
| vless-in | 4 KiB × 10,000 | -4.3% | -4.4% | 4/4 | 4/4 |
| anytls-in | 4 KiB × 10,000 | -3.6% | -4.3% | 4/4 | 4/4 |
| ss-in | 64 MiB | -5.2% | -4.2% | 3/4 | 3/4 |
| vless-out | 4 KiB × 10,000 | -5.5% | -4.0% | 4/4 | 4/4 |
| trojan-out | 4 KiB × 10,000 | -6.4% | -4.0% | 4/4 | 4/4 |
| anytls-out | 4 KiB × 10,000 | -3.5% | -3.5% | 3/4 | 3/4 |
| vmess-in | 4 KiB × 10,000 | -2.9% | -3.3% | 4/4 | 4/4 |
| ss-out | 4 KiB × 10,000 | -3.6% | -3.3% | 4/4 | 4/4 |
| mieru-out | 1 MiB × 10 | -6.6% | -2.8% | 4/4 | 2/4 |
| vless-in | 64 MiB | -6.0% | -2.3% | 3/4 | 3/4 |
| http-in | 4 KiB × 10,000 | -3.1% | -2.3% | 4/4 | 4/4 |
| socks5-out | 4 KiB × 10,000 | -2.3% | -2.2% | 3/4 | 3/4 |
| http-out | 4 KiB × 10,000 | -3.5% | -2.1% | 4/4 | 4/4 |
| tuic-in | 64 MiB | +0.2% | -1.7% | 1/4 | 2/4 |
| vmess-out | 4 KiB × 10,000 | -1.9% | -1.6% | 4/4 | 4/4 |
| socks5-in | 4 KiB × 10,000 | -3.3% | -1.6% | 4/4 | 4/4 |
| vless-out | 64 MiB | +2.5% | -1.6% | 1/4 | 3/4 |
| snell-in | 4 KiB × 10,000 | -2.8% | -1.2% | 4/4 | 4/4 |
| trusttunnel-out | 1 MiB × 10 | -2.8% | -0.5% | 3/4 | 2/4 |

[UDP 的 448 行逐轮数据](protocol-tuning-udp-2026-12.csv)覆盖 28 条路径的 64 和 900 字节回显。每轮每种长度记录 1,000 次往返，校验地址、序号和内容。按每轮分位数的中位数计算，rill 的 P50 和 P95 都在 56/56 项更低。分别有 52 和 40 项四轮全胜。TrustTunnel 出站 900 字节的 P50 仅领先 0.15%，Trojan 入站同长度的 P95 仅领先 0.08%。这两条路径本轮都没有修改，不能据此推断已消除延迟差距。

| UDP 路径 | 64 字节 P50 | 64 字节 P95 | 900 字节 P50 | 900 字节 P95 |
|---|---:|---:|---:|---:|
| shadowquic-in | 66.938 / 72.886 | 77.833 / 83.334 | 69.073 / 74.844 | 78.834 / 86.062 |
| shadowquic-out | 64.166 / 74.208 | 73.812 / 84.916 | 66.615 / 76.239 | 76.812 / 87.375 |
| trusttunnel-out | 72.583 / 73.865 | 81.896 / 83.916 | 75.750 / 75.864 | 87.167 / 88.020 |
| sudoku-in | 63.542 / 67.886 | 73.459 / 75.645 | 82.719 / 89.562 | 92.042 / 98.000 |
| sudoku-out | 60.261 / 68.114 | 69.166 / 75.646 | 79.250 / 90.188 | 87.125 / 98.188 |

表中每格依次为 rill 和 mihomo 的往返微秒数，越低越好。

## 剩余差距与工作线程对照

4 KiB 请求每次都等待响应，涵盖客户端、内核调度、传输层、对端和回显服务。按原始对照的 SOCKS5 入站成绩计算，每次往返约为 49.5 和 47.9 微秒，约 1.6 微秒的差距就足以解释 3.26% 的吞吐落差。这个数字无法单独归因于协议编解码。

[单线程对照](protocol-matrix-2026-12.md#工作线程实验)只让部分负载受益。又选了四条路径，用同一新版二进制比较默认线程数、两个 Tokio 工作线程和 mihomo，六轮覆盖所有顺序。[双线程逐轮计时](protocol-tuning-workers-2026-12.csv)的三列吞吐量以 Gbit/s 计。

| 路径 | 负载 | 默认 rill | 双线程 rill | mihomo | 双线程较默认 | 双线程较 mihomo | 双线程胜过 mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| socks5-in | 4 KiB × 10,000 | 1.321 | 1.326 | 1.349 | +0.4% | -1.7% | 0/6 |
| socks5-in | 1 MiB × 10 | 27.115 | 27.196 | 25.822 | +0.3% | +5.3% | 5/6 |
| socks5-in | 64 MiB | 37.727 | 35.509 | 35.230 | -5.9% | +0.8% | 4/6 |
| trojan-out | 4 KiB × 10,000 | 1.222 | 1.228 | 1.295 | +0.5% | -5.2% | 0/6 |
| trojan-out | 1 MiB × 10 | 14.992 | 14.900 | 12.491 | -0.6% | +19.3% | 6/6 |
| trojan-out | 64 MiB | 26.110 | 25.949 | 24.651 | -0.6% | +5.3% | 5/6 |
| anytls-out | 4 KiB × 10,000 | 1.088 | 1.085 | 1.114 | -0.2% | -2.5% | 0/6 |
| anytls-out | 1 MiB × 10 | 13.827 | 14.216 | 16.579 | +2.8% | -14.3% | 0/6 |
| anytls-out | 64 MiB | 16.873 | 17.980 | 18.373 | +6.6% | -2.1% | 2/6 |
| trusttunnel-out | 4 KiB × 10,000 | 0.973 | 0.975 | 0.974 | +0.2% | +0.1% | 4/6 |
| trusttunnel-out | 1 MiB × 10 | 10.251 | 10.360 | 10.584 | +1.1% | -2.1% | 2/6 |
| trusttunnel-out | 64 MiB | 11.819 | 11.802 | 13.260 | -0.1% | -11.0% | 1/6 |

双线程让 AnyTLS 出站 64 MiB 提高 6.6%，仍低于同场 mihomo 2.1%，六轮中只赢两轮。AnyTLS 出站 1 MiB 仍落后 14.3%。TrustTunnel 出站 64 MiB 几乎没有变化。SOCKS5 入站 64 MiB 则下降了 5.9%。四条路径的 4 KiB 吞吐变化均不到 0.6%，单独调整线程数无法稳定扭转小包差距。

### 下一步最值得验证的改动

1. **AnyTLS 出站**。大包差距最大。[写入队列](../../crates/rill-anytls/src/session/stream.rs)用 `Bytes::copy_from_slice` 保存调用方数据，[帧编码器](../../crates/rill-anytls/src/protocol/codec.rs)再把内容复制到带头部的缓冲区。[会话写任务](../../crates/rill-anytls/src/session/session.rs)即使在填充结束后也逐帧写入并刷新。优先试验入队时预留头部空间，比较每 GiB 的分配和复制量，同时保留队列容量限制、填充规则、关闭顺序和显式刷新语义。
2. **TrustTunnel 出站**。[HTTP/2 路径](../../crates/rill-proxy/src/trusttunnel/protocol/http2.rs)配置 128 KiB 流接收窗口和 2 MiB 连接窗口，每次最多提交 16 KiB 数据。可分别统计等待发送容量的次数以及接收窗口更新频率，再单独改变其中一项，监测吞吐和多流内存。直接扩大所有窗口可能增加常驻内存。
3. **多协议 4 KiB 往返**。先用同一客户端分别测量直接回显、单个代理和完整链路，记录每次往返的线程唤醒、读写系统调用次数。这样才能区分公共转发路径和协议层各自的成本。

这些是根据代码检查提出的实验方向，尚未测得各项开销占比。此次保留默认线程配置。

## 复现与校验

两版 rill 都使用 `mihomo-protocols` 特性。新版 36,437,648 字节，较旧版增加 32 字节。四个文件的 SHA-256 如下。

| 文件 | SHA-256 |
|---|---|
| 新版 rill | `8170a34d0324b8e9401f9f671db4a57fb6ec7273ae4ed2f56a2875cf020cb95f` |
| 旧版 rill | `9ae72dec28ed743b28d045ab79094debcee66e6d789d0d405badd4e607364fa1` |
| mihomo | `ab7097e9c93227b6f60db8640b3a5057d87e6120ccaaced8f3a4f2381569618d` |
| throughput_interleaved | `433b51eb6e882fd3a5f6a59ced620c271df89f5abc4c1579229c8dc0df6baffd` |

可直接重算仓库中的计时数据，脚本会校验轮次和执行顺序。

```sh
python3 -B bench/protocol_summary.py --gaps docs/benchmarks/protocol-final-2026-12.csv
python3 -B bench/protocol_summary.py --baseline docs/benchmarks/protocol-tuning-paired-2026-12.csv
python3 -B bench/protocol_summary.py --compare-workers 2 docs/benchmarks/protocol-tuning-workers-2026-12.csv
python3 -B bench/protocol_summary.py docs/benchmarks/protocol-tuning-tcp-2026-12.csv
python3 -B bench/protocol_summary.py --gaps docs/benchmarks/protocol-tuning-tcp-2026-12.csv
python3 -B bench/protocol_summary.py docs/benchmarks/protocol-tuning-udp-2026-12.csv
python3 -B bench/protocol_summary.py --gaps docs/benchmarks/protocol-tuning-udp-2026-12.csv
```

重新运行时，将 `MIHOMO_BIN` 和 `RILL_BEFORE` 分别指向 mihomo 及预先保存的旧版 rill。只有三版本对照需要旧版。使用新的输出目录，以免混用其他构建的样本。

```sh
cargo build --locked --release -p rill-app --features mihomo-protocols
cargo build --locked --release -p rill-bench --example throughput_interleaved
python3 -B tests/quic_interop.py --mihomo "$MIHOMO_BIN" --case shadowquic shadowquic-stream
python3 -B tests/segmented_interop.py --mihomo "$MIHOMO_BIN" --case sudoku sudoku-ascii legacy
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --paths shadowquic-in sudoku-out sudoku-in shadowquic-out --rounds 6 --output target/tuning-paired
python3 -B bench/protocol_summary.py --baseline target/tuning-paired/samples.csv
python3 -B bench/protocol_udp.py --mihomo "$MIHOMO_BIN" --output target/tuning-udp.csv
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --rounds 4 --output target/tuning-tcp
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --compare-workers 2 \
  --paths socks5-in trojan-out anytls-out trusttunnel-out --rounds 6 --output target/tuning-workers
```
