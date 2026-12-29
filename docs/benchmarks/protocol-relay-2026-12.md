# TLS 预读与 macOS 转发合并写入，2026-12-29

[上轮十二轮对照](protocol-outbound-2026-12.md#单代理直连对照)中，VLESS 出站 64 MiB 较此前构建慢 4.0%，较 mihomo 慢 6.3%。本次使用上轮已提交的 `e0a3132` 作为基线。Apple M4、macOS 15.6 arm64、默认工作线程数、Rust 1.98.1、`mihomo-protocols` 构建，比较对象为 mihomo v1.19.36。所有测试走本机 IPv4 回环。单连接回显的结果无法外推到公网、多用户并发或其他系统。

## 最终矩阵

[TCP 逐轮计时](protocol-relay-tcp-2026-12.csv)覆盖 15 种协议、两种方向和三档负载。每条路径用四轮交替运行的吞吐中位数比较。各阶段的矩阵来自不同场次，变化包含运行环境波动。评估具体改动优先看下方同场十二轮对照。

| 吞吐领先项 | [上个提交](protocol-outbound-2026-12.md) | [只做预读](protocol-tls-2026-12.md) | 最终构建 |
|---|---:|---:|---:|
| 4 KiB × 10,000 | 13/30 | 13/30 | 11/30 |
| 1 MiB × 10 | 27/30 | 27/30 | 29/30 |
| 64 MiB | 22/30 | 25/30 | 26/30 |
| 全部 | 62/90 | 65/90 | 66/90 |
| 四轮全胜 | 53 | 53 | 52 |
| 四轮全负 | 20 | 18 | 18 |
| 落后超过 2% | 18 | 21 | 20 |

最终构建的 24 项落后中有 19 项是 4 KiB，这一档最大差距为 Trojan 入站的 6.12%。1 MiB 只有 Mieru 出站落后 6.09%。64 MiB 落后的四项为 SOCKS5 入站 8.41%、Mieru 入站 4.03%、VLESS 出站 2.40% 和 TUIC 入站 0.91%。VLESS 出站和 Trojan 入站 64 MiB 在四轮和十二轮两组比较中的排名方向相反，尚不能确认稳定优势。

[UDP 逐轮计时](protocol-relay-udp-2026-12.csv)覆盖 14 种协议的入站和出站，各测 64 和 900 字节。每轮每项 1,000 次回显。四轮 P50 和 P95 的中位数分别有 55/56、56/56 项低于 mihomo，分别有 55、40 项四轮全胜。唯一落后的是 TrustTunnel 出站 900 字节 P50，76.239 对 75.854 微秒，慢 0.51%，四轮均落后。[独立复核十二轮](protocol-relay-udp-repeat-2026-12.csv)时该项为 75.010 对 75.875 微秒，十二轮均领先。此项次序存在波动，保留原矩阵计数。

## 改动

BoringSSL 先向底层流读取 5 字节 TLS 记录头，再请求记录正文。在 TCP 队列里已有完整记录的情况下，这会拆成两次读取。现在 [ReadAhead](../../crates/rill-transport/src/tls/read_ahead.rs) 在握手后一次最多读取 32 KiB 密文。短读立即返回，记录校验、解密和边界仍由 BoringSSL 处理。常规 BoringSSL 客户端和协商 ALPN 的客户端使用此路径。服务端在普通 TLS 流上启用，单独分派的 HTTP/2、AnyTLS 和 Realm 入站保持原策略。调用方自行接管底层流的 `connect_typed`、REALITY 和 QUIC 保持原实现。

每个工作线程最多缓存一个空闲缓冲。尚有预读字节时，连接独占这一块内存，读完即归还。连接因背压滞留数据时可能多占 32 KiB。Vision 切换至原始流时先读完当前 TLS 记录的剩余明文，再交付底层已预读的字节，并停止继续预读。写入、刷新和半关闭仍直接交给原流。

## TLS 预读参数试验

独立精简构建中，以相同二进制切换普通缓冲读取和原始读取。每组含 mihomo 对照，六轮覆盖三种进程的全部次序。下表只用于选取容量，正式构建使用按需复用的实现。每格为 VLESS 出站吞吐中位数，单位 Gbit/s。

| 预读容量 | 4 KiB × 10,000 原始 → 预读 | 1 MiB × 10 原始 → 预读 | 64 MiB 原始 → 预读 | 同场 mihomo 64 MiB |
|---|---:|---:|---:|---:|
| 8 KiB | 1.209 → 1.217 | 14.117 → 13.924 | 23.189 → 23.749 | 23.863 |
| 32 KiB | 1.212 → 1.224 | 14.153 → 14.297 | 23.530 → 24.816 | 24.037 |
| 64 KiB | 1.196 → 1.207 | 14.279 → 14.151 | 22.854 → 24.749 | 23.775 |

另做了三组六轮 Mieru 实验。保持线上分段上限 32 KiB，单次编码上限从 32 KiB 提高到 128 KiB，入站 64 MiB 从 7.180 到 7.217 Gbit/s。单独给大帧预留 64 KiB 接收空间，从 7.142 到 7.102。两项同时启用，从 7.390 到 7.350，且出站 1 MiB 从 5.853 降到 5.625。三组都没有稳定收益，未合入。

[预读单独验证](protocol-tls-2026-12.md)记录第一阶段的数据、内存开销和追加的 HTTP 入站对照。仅做预读时，VLESS 出站 64 MiB 较上个提交快 4.0%，较 mihomo 慢 2.9%。

## 加入转发层合并写入

单独预读后，BoringSSL 每次仍最多返回一条解密记录。对持续传输的 16 KiB 记录，原来的转发循环每读一条就要调用一次写入。现在 [macOS 转发循环](../../crates/rill-tunnel/src/relay.rs) 在进入大流量模式后，若本次已读到 8–32 KiB、且本方向还有足够的预算和空间，最多再尝试三次立即读取，再把数据一起交给写端。任一次读取需要等待时，已有字节立即进入写入流程。此策略覆盖使用这段转发逻辑的大流量 TCP 连接，Sudoku 入站例外。其他操作系统保持原实现。

读取到 EOF 或错误前已经接收的字节仍需交付。即使写入受阻，也会保留未写完的部分，写完后再关闭写方向或返回读错误。两方向交替，每次轮询仍最多转发 256 KiB。新测试覆盖合并次数上限、后续读取暂时无数据、写入背压下的 EOF 和错误、双向公平性和分配。单独测量转发层时，1 KiB 和 16 KiB 两种读块在初始化、空闲轮询和无背压复制中均为零次堆分配。

### 实验构建的合并次数对照

同一精简构建启用预读，两个实验分别与不合并和 mihomo 比较。六轮覆盖三种程序的全部顺序，单位为 Gbit/s，按每组的**不合并 → 合并**表示。试验性开关未进入正式构建。

| 路径 | 1 MiB，最多两次 | 1 MiB，最多四次 | 64 MiB，最多两次 | 64 MiB，最多四次 |
|---|---:|---:|---:|---:|
| VLESS 出站 | 14.519 → 14.861 | 14.361 → 15.310 | 24.748 → 25.095 | 24.856 → 25.793 |
| VLESS 入站 | 13.898 → 14.358 | 13.565 → 14.436 | 23.463 → 24.902 | 23.583 → 24.946 |
| Mieru 入站 | 6.527 → 6.494 | 6.419 → 6.456 | 7.217 → 7.290 | 7.179 → 7.299 |

选择最多四次。实验版仅在首块检查 32 KiB 上限，正式版还会在后续每块检查，避免继续合并本身已经较大的读块。

### Sudoku 入站单独处理

使用相同的合并策略时，[十二轮对照](protocol-relay-sudoku-control-2026-12.csv)发现 Sudoku 入站 1 MiB 由 1.911 降为 1.843 Gbit/s，下降 3.6%。在相同的精简实验二进制中[切换合并次数](protocol-relay-sudoku-lab-2026-12.csv)，六轮中位数从逐次写入的 1.911 降为四次合并的 1.832 Gbit/s，下降 4.1%。后一组 CSV 的 `before` 和 `rill` 分别对应关闭和开启合并。

Sudoku 每解码一个字节要处理四条线索。合并可能让已经解出的数据等候后续计算。这一解释还需要更细的时序测量。根据对照结果，[TCP 路由入口](../../crates/rill-tunnel/src/tcp.rs)在 macOS 上对来自 Sudoku 入站的连接关闭两方向的读合并，仍复用原来的转发缓冲。其他入站保持合并。最终矩阵和下方十二轮比较均使用修正后的同一个发布构建。

## 十二轮正式构建对照

[三版本原始计时](protocol-relay-paired-2026-12.csv)按六种排列轮换，每种顺序两轮。两版 rill 均启用相同的可选功能。入站替换服务端，出站替换客户端，另一端固定为 mihomo。4 KiB 在同一连接上串行回显一万次，1 MiB 做十次独立传输，64 MiB 做一次持续双向传输。每轮按上传和回显字节总数计算 Gbit/s，再取十二轮中位数。胜出轮数按同轮直接比较。

| 路径 | 负载 | 上个提交 | 联合优化 | mihomo | 较上个提交 | 较 mihomo | 胜过 mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| sudoku-in | 4 KiB | 0.501 | 0.499 | 0.443 | -0.3% | +12.7% | 12/12 |
| sudoku-in | 1 MiB | 1.914 | 1.907 | 1.797 | -0.4% | +6.1% | 7/12 |
| sudoku-in | 64 MiB | 2.342 | 2.340 | 2.298 | -0.1% | +1.8% | 12/12 |
| vless-out | 4 KiB | 1.221 | 1.227 | 1.296 | +0.5% | -5.3% | 0/12 |
| vless-out | 1 MiB | 14.395 | 15.118 | 12.597 | +5.0% | +20.0% | 12/12 |
| vless-out | 64 MiB | 24.152 | 25.122 | 24.295 | +4.0% | +3.4% | 10/12 |
| trojan-out | 4 KiB | 1.223 | 1.226 | 1.283 | +0.3% | -4.4% | 0/12 |
| trojan-out | 1 MiB | 15.108 | 15.355 | 12.649 | +1.6% | +21.4% | 12/12 |
| trojan-out | 64 MiB | 26.276 | 26.395 | 24.629 | +0.5% | +7.2% | 12/12 |
| vless-in | 4 KiB | 1.224 | 1.216 | 1.294 | -0.7% | -6.0% | 0/12 |
| vless-in | 1 MiB | 13.620 | 14.370 | 12.581 | +5.5% | +14.2% | 12/12 |
| vless-in | 64 MiB | 23.041 | 25.438 | 23.811 | +10.4% | +6.8% | 11/12 |
| trojan-in | 4 KiB | 1.224 | 1.217 | 1.295 | -0.5% | -6.0% | 0/12 |
| trojan-in | 1 MiB | 13.677 | 14.525 | 12.585 | +6.2% | +15.4% | 12/12 |
| trojan-in | 64 MiB | 23.112 | 24.729 | 25.162 | +7.0% | -1.7% | 5/12 |
| http-in | 4 KiB | 1.322 | 1.316 | 1.369 | -0.5% | -3.8% | 1/12 |
| http-in | 1 MiB | 27.303 | 27.782 | 25.945 | +1.8% | +7.1% | 12/12 |
| http-in | 64 MiB | 36.770 | 35.526 | 35.034 | -3.4% | +1.4% | 4/12 |
| mieru-in | 4 KiB | 0.894 | 0.892 | 0.751 | -0.2% | +18.8% | 12/12 |
| mieru-in | 1 MiB | 6.424 | 6.462 | 6.070 | +0.6% | +6.5% | 12/12 |
| mieru-in | 64 MiB | 7.103 | 7.242 | 7.560 | +1.9% | -4.2% | 1/12 |

- VLESS 和 Trojan 双向的 1 MiB 均连续十二轮领先 mihomo。VLESS 出站 64 MiB 较上个提交快 4.0%，较 mihomo 快 3.4%，分别赢了 9 轮和 10 轮。上轮回退与本轮改善来自不同场次，不能把百分比直接相抵。
- 64 MiB 入站相对上个提交的提升较大。VLESS 提升 10.4%，Trojan 提升 7.0%。Trojan 入站这一档十二轮都超过上个提交，但只有五轮超过 mihomo。Trojan 出站这一档的提升仅 0.5%，它相对 mihomo 的大部分优势在上个提交就已存在。
- 四条 TLS 路径的 4 KiB 仍每轮落后，差距在 4.4% 到 6.0% 之间。Mieru 入站 64 MiB 较上个提交快 1.9%，但仍比 mihomo 慢 4.2%，只有一轮领先。
- 关闭 Sudoku 入站的合并后，1 MiB 相对上个提交的降幅从 3.6% 缩至 0.4%。同场 mihomo 吞吐波动较大，这一档仅有七轮领先。

HTTP 入站 64 MiB 吞吐中位数较上个提交低 3.4%，逐轮比较两版各胜六轮。新版范围为 28.06–39.45 Gbit/s，上个提交为 22.31–39.57 Gbit/s。[另一组十二轮对照](protocol-relay-http-2026-12.csv)中该项较上个提交低 1.7%，较 mihomo 高 0.3%。这条路径的吞吐波动大，两次对照均未显示相比上个提交的提升。

[SOCKS5 和 Mieru 追加对照](protocol-relay-controls-2026-12.csv)中，SOCKS5 入站 64 MiB 的中位数为 37.359 Gbit/s，分别高于上个提交和 mihomo 4.3% 和 8.7%。十二轮中九轮领先 mihomo，未稳定复现四轮矩阵的 8.41% 落后。Mieru 出站 1 MiB 则仍有十一轮落后于 mihomo，中位数慢 5.3%，较上个提交慢 0.2%。

## 小包进程计数

[macOS 进程计数](protocol-relay-taskinfo-2026-12.csv)覆盖六轮，每轮在一条已预热连接上回显并校验 10,000 个 4 KiB 请求。使用 `proc_pidinfo(PROC_PIDTASKINFO)`，被测进程的后台任务也计入。每轮除以请求数后取中位数。Python 从同一线程驱动两端，这里的延迟与 Rust 吞吐基准分别比较。每格按**上个提交 / 联合优化 / mihomo**排列。

| 路径 | Unix 系统调用/次 | 上下文切换/次 | 往返微秒 |
|---|---:|---:|---:|
| direct | 6.13 / 6.12 / 8.42 | 2.12 / 2.11 / 2.30 | 31.12 / 31.18 / 30.48 |
| socks5-out | 7.49 / 7.47 / 12.47 | 3.49 / 3.47 / 5.46 | 50.52 / 50.28 / 48.75 |
| vless-out | 9.46 / 7.45 / 12.43 | 3.46 / 3.44 / 5.50 | 53.70 / 53.36 / 51.91 |
| trojan-out | 9.48 / 7.42 / 12.42 | 3.47 / 3.42 / 5.50 | 53.43 / 53.31 / 51.76 |

VLESS 和 Trojan 出站每次往返分别减少约 2.01 次和 2.06 次系统调用。对应的延迟仅缩短 0.34 和 0.12 微秒，与 mihomo 仍相差 1.45 和 1.55 微秒。进程级计数无法分辨系统调用类型，也不能直接定位唤醒和调度延迟。

## 内存和二进制大小

[四轮内存测量](protocol-relay-idle-2026-12.csv)使用 macOS `proc_pid_rusage`。每条连接收发并校验 4 KiB 随机数据，连接保持打开。累计 16 条后等待 200 毫秒采样，追加 240 条后等待 500 毫秒再采样，随后以相反顺序逐条校验收发。每轮重启进程，交替测量新旧版本。物理占用取 `ri_phys_footprint`，RSS 包含映射页，两者口径不同。最后一列先在每轮对物理占用求差并除以 240，表内各列取中位数。

| 路径 | 版本 | 16 条物理占用 KiB | 256 条物理占用 KiB | 256 条 RSS KiB | 每新增连接物理占用 KiB |
|---|---|---:|---:|---:|---:|
| VLESS 出站 | 上个提交 | 9,104 | 13,440 | 22,312 | 18.20 |
| VLESS 出站 | 联合优化 | 9,072 | 13,280 | 22,168 | 17.70 |
| VLESS 入站 | 上个提交 | 8,144 | 11,648 | 20,368 | 14.60 |
| VLESS 入站 | 联合优化 | 8,264 | 11,736 | 20,416 | 14.27 |

[复测说明](protocol-small-2026-12.md#内存和验证)　最初两个进程共用日志目录，只有先启动的一版能获取日志锁。此表和原始内存采样已用相同二进制、独立临时目录重测。各列单独取中位数，最后一列先逐轮计算差值再除以 240。256 条连接时，出站和入站的进程物理占用较上个提交分别变化 -160 KiB 和 +88 KiB。此处只测试了排空后保持打开的连接，未覆盖所有连接同时保留未读数据的情况。macOS arm64 发布程序从 36,421,072 增至 36,470,672 字节，增加 49,600 字节。

## 复现

先保存上个提交用相同参数构建的 rill，设置 `RILL_BEFORE` 和 `MIHOMO_BIN` 为两个参考程序的路径。使用新的输出目录，逐项执行。系统调用采样仅适用于 macOS。

```sh
cargo build --locked --release -p rill-app --features mihomo-protocols
cargo build --locked --release -p rill-bench --example throughput_interleaved
python3 -B bench/protocol_taskinfo.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" --idle --paths vless-out vless-in --output target/tls-idle.csv
python3 -B bench/protocol_taskinfo.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" --output target/tls-task.csv
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --paths sudoku-in vless-out trojan-out vless-in trojan-in http-in mieru-in --rounds 12 --output target/tls-paired
python3 -B bench/protocol_summary.py --baseline target/tls-paired/samples.csv
python3 -B bench/protocol_udp.py --mihomo "$MIHOMO_BIN" --output target/tls-udp.csv
python3 -B bench/protocol_udp.py --mihomo "$MIHOMO_BIN" --path trusttunnel-out --rounds 12 --output target/trusttunnel-udp-repeat.csv
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" --paths http-in --rounds 12 --output target/http-repeat
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" --paths socks5-in mieru-out --rounds 12 --output target/controls
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --rounds 4 --output target/tls-matrix
python3 -B bench/protocol_summary.py --gaps target/tls-matrix/samples.csv
python3 -B bench/protocol_summary.py --gaps target/tls-udp.csv
```
