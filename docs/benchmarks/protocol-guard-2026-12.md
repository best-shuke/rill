# QUIC 连续回显与 Mieru 大包吞吐，2026-12-29

TUIC 和 Hysteria2 入站的 4 KiB 连续回显分别比 mihomo 快 7.6% 和 5.3%，两项均赢了 12 轮。Mieru 入站 64 MiB 的差距缩小到 0.2%–0.5%，出站 1 MiB 缩小到 3.1%–3.7%。这两项在两组测试里分别赢了 6/24 和 3/24 轮，仍然落后。

主测 4 条路径的 8 项大包吞吐都比上版高。加上另外 4 条对照路径，共 24 个 TCP 吞吐中位数，其中 21 个高于 mihomo。本轮上版领先的 17 项都保持了领先。此处用同一轮上版与 mihomo 的实际成绩识别原有优势，未把复测重复计入总数。

## 测量方法

在 Apple M4、macOS 15.6 arm64 的 IPv4 回环上测试。上版沿用[小包延迟测试](protocol-small-2026-12.md)的二进制，新版基于同一工作区。两者均为 Rust 1.98.1 的 release 构建，开启 `mihomo-protocols`，使用默认工作线程数、独立的配置目录和日志数据库。mihomo 为 v1.19.36。结果仅适用于这台机器及这些负载。

入站由 mihomo 客户端连接被测服务端，出站由被测客户端连接 mihomo 服务端。Mieru 使用 TCP，关闭多路复用，强制校验用户提示。三方均预热，每 6 轮均匀轮换三种程序的所有排列。每轮依次测单连接串行回显 10,000 次、10 条新连接各传 1 MiB、1 条新连接传 64 MiB。大包并行读写，计时从本地 SOCKS 建连后开始。吞吐为双向字节合计除以耗时，表中取各轮 Gbit/s 的中位数，最后一列统计同轮胜次。

初期实验发现有构建复用了旧依赖，该组数据已作废。另一个候选版本在 100 KiB Mieru 互通测试中出现超时，其所有数据也已剔除。以下正式结果只使用核对过的二进制。SHA-256 如下。

| 程序 | 摘要 |
|---|---|
| 新版 | `e427e853bc504d2303ebfe2d856422d0fe6ef7fbc356589fbd71e6fbf5de848d` |
| 上版 | `1d020269079a4b2994291331bc5623852e06f0a94467ff050bda799070764182` |
| mihomo | `ab7097e9c93227b6f60db8640b3a5057d87e6120ccaaced8f3a4f2381569618d` |
| throughput_interleaved | `433b51eb6e882fd3a5f6a59ced620c271df89f5abc4c1579229c8dc0df6baffd` |

## TCP 主测试

[12 轮原始数据](protocol-guard-tcp-2026-12.csv)

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| tuic-in | 4KiB_x10000 | 0.658 | 0.825 | 0.767 | +25.4% | +7.6% | 12/12 |
| tuic-in | 1MiB_x10 | 3.615 | 4.088 | 3.567 | +13.1% | +14.6% | 12/12 |
| tuic-in | 64MiB | 3.771 | 4.263 | 3.800 | +13.0% | +12.2% | 12/12 |
| hysteria2-in | 4KiB_x10000 | 0.654 | 0.807 | 0.767 | +23.3% | +5.3% | 12/12 |
| hysteria2-in | 1MiB_x10 | 3.454 | 3.964 | 3.461 | +14.8% | +14.5% | 12/12 |
| hysteria2-in | 64MiB | 3.470 | 4.012 | 3.445 | +15.6% | +16.5% | 12/12 |
| mieru-in | 4KiB_x10000 | 0.899 | 0.898 | 0.750 | -0.2% | +19.7% | 12/12 |
| mieru-in | 1MiB_x10 | 6.604 | 6.667 | 6.145 | +1.0% | +8.5% | 12/12 |
| mieru-in | 64MiB | 7.261 | 7.647 | 7.665 | +5.3% | -0.2% | 4/12 |
| mieru-out | 4KiB_x10000 | 0.885 | 0.884 | 0.748 | -0.1% | +18.1% | 12/12 |
| mieru-out | 1MiB_x10 | 5.884 | 6.067 | 6.262 | +3.1% | -3.1% | 2/12 |
| mieru-out | 64MiB | 7.997 | 8.146 | 7.732 | +1.9% | +5.4% | 12/12 |

### QUIC 结束的流如何影响后续请求

在本地对照中，关闭修复后一次采样看到会话仍登记 132 条流，其中 131 条接收已结束。对端发送 STOP_SENDING 和 FIN 后，quiche 可能已回收流。此时 `stream_send` 返回的 `Done` 和临时流控阻塞相同。原逻辑把已经结束的流重新登记为等待写入，每次收包都可能唤醒这些转发任务，持续到半关闭空闲计时器到期。仅筛选可读流没有消除降速。

新版在收到 `Done` 后用 `stream_capacity` 确认流是否仍然存在，已回收的流立即结束写入。仍受流控限制的流继续等待，尚未创建的本地流单独处理 `StreamLimit`。保留原来的半关闭超时和正常半关闭语义。接收端按 quiche 的可读列表唤醒读者。服务端收到至多 3 个包的短突发时，若有流等待读取且无等待写入的流和排队的数据报，允许 ACK 随响应一起发送。下一次写入通知、收包或最长 1 ms 的定时器会恢复发包，连续两轮不会重复推迟。定时器精度受运行时调度影响。

下表单独取 4 KiB 回显前后各三轮的中位数，单位为 Gbit/s。

| 路径 | 上版前 3 轮 | 上版末 3 轮 | 新版前 3 轮 | 新版末 3 轮 | mihomo 前 3 轮 | mihomo 末 3 轮 |
|---|---:|---:|---:|---:|---:|---:|
| tuic-in | 0.750 | 0.635 | 0.825 | 0.827 | 0.767 | 0.768 |
| hysteria2-in | 0.745 | 0.636 | 0.806 | 0.810 | 0.767 | 0.767 |

### Mieru 的读写边界

- 客户端每次至多提交 16 KiB，服务端每次至多提交 32 KiB 减去 16 字节的认证标签。接收仍兼容对端发来的完整 32 KiB 载荷。握手、认证、重放检查和随机数序列沿用原规则。
- 成功接收至少 8 KiB 的记录，或客户端完成双向初始化后开始至少 8 KiB 的写入，才把原有读取器连同未消费的密文移入接收任务。小包沿用同步轮询路径。收发状态分开，消费端在取出记录后推进确认序号。
- 队列最多容纳三条记录，满时接收任务还可能持有一条等待入队的记录。还需计入解码缓冲区、未消费的部分和任务本身。写入触发交接时会唤醒此前等待读取的任务，让它改为等待队列，防止套接字的唤醒目标切换到后台任务后丢失通知。连接关闭时取消任务。新增测试覆盖交接时的缓存、满尺寸记录、错误标签、双向半关闭和任务释放。

## 交换测试次序复测 Mieru

[第二组 12 轮](protocol-guard-confirm-2026-12.csv)先测出站，再测入站。使用同一组程序，重新启动对端进程。两组结果各自保留。

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| mieru-out | 4KiB_x10000 | 0.885 | 0.884 | 0.759 | -0.1% | +16.6% | 12/12 |
| mieru-out | 1MiB_x10 | 5.893 | 6.044 | 6.274 | +2.6% | -3.7% | 1/12 |
| mieru-out | 64MiB | 8.052 | 8.142 | 7.726 | +1.1% | +5.4% | 12/12 |
| mieru-in | 4KiB_x10000 | 0.898 | 0.897 | 0.759 | -0.1% | +18.2% | 12/12 |
| mieru-in | 1MiB_x10 | 6.566 | 6.753 | 6.188 | +2.8% | +9.1% | 12/12 |
| mieru-in | 64MiB | 7.311 | 7.624 | 7.665 | +4.3% | -0.5% | 2/12 |

## 其他路径

[6 轮 TCP 对照](protocol-guard-control-2026-12.csv)覆盖 Hysteria2 出站和共用帧读写器的 Sudoku 入站。

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| hysteria2-out | 4KiB_x10000 | 0.807 | 0.802 | 0.767 | -0.7% | +4.5% | 6/6 |
| hysteria2-out | 1MiB_x10 | 3.804 | 3.839 | 3.452 | +0.9% | +11.2% | 6/6 |
| hysteria2-out | 64MiB | 3.663 | 3.717 | 3.479 | +1.5% | +6.8% | 6/6 |
| sudoku-in | 4KiB_x10000 | 0.506 | 0.505 | 0.447 | -0.0% | +13.1% | 6/6 |
| sudoku-in | 1MiB_x10 | 1.901 | 1.906 | 1.939 | +0.3% | -1.7% | 1/6 |
| sudoku-in | 64MiB | 2.137 | 2.130 | 2.097 | -0.3% | +1.6% | 6/6 |

[TUIC 出站 12 轮](protocol-guard-tuic-repeat-2026-12.csv)用于核对流回收修复对客户端的影响。

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| tuic-out | 4KiB_x10000 | 0.851 | 0.848 | 0.758 | -0.4% | +11.9% | 12/12 |
| tuic-out | 1MiB_x10 | 4.590 | 4.618 | 3.531 | +0.6% | +30.8% | 12/12 |
| tuic-out | 64MiB | 4.665 | 4.747 | 3.715 | +1.8% | +27.8% | 12/12 |

[Sudoku 出站 12 轮](protocol-guard-sudoku-repeat-2026-12.csv)用于复查共用读写器的另一种协议。

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| sudoku-out | 4KiB_x10000 | 0.499 | 0.500 | 0.442 | +0.3% | +13.1% | 12/12 |
| sudoku-out | 1MiB_x10 | 2.178 | 2.075 | 1.928 | -4.7% | +7.7% | 11/12 |
| sudoku-out | 64MiB | 2.120 | 2.137 | 2.026 | +0.8% | +5.4% | 12/12 |

TUIC 和 Hysteria2 出站的 1 MiB、64 MiB 在同轮比较中均高于上版和 mihomo。Sudoku 入站 1 MiB 仍比 mihomo 慢 1.7%，上版同轮慢 2.0%。这一项在较早的测试中有过领先，当前不能视为稳定领先。

Sudoku 出站 1 MiB 的回退最大。按主表口径，新旧两组吞吐中位数相差 −4.7%。逐轮先算新版与上版的吞吐比值再取中位数，结果为 −0.3%。两者在这些样本上的差别较大，不能凭此断言回退完全来自代码，也不能忽略主表的差距。新版仍比 mihomo 高 7.7%，12 轮中胜出 11 次。Sudoku 沿用原来的读取器和 32 KiB 的单次写入上限。

## 延迟和内存

[已建连接延迟](protocol-guard-warm-2026-12.csv)由 Python 在同一线程驱动两端并核对回显内容。每程序每轮每种长度 3,000 次，先计算每轮分位数，再取 6 轮中位数。它和 Rust 连续吞吐测试使用不同的驱动与连接生命周期。第一次执行到 TUIC 入站建连时，本地回显端 accept 超时，该组数据作废。完整重跑和 12 次独立重启对端的短测均通过，超时原因未确定。单位为微秒，数值越低越好。

| mode | path | bytes | metric | before µs | rill µs | mihomo µs | vs before | vs mihomo |
|---|---|---:|---|---:|---:|---:|---:|---:|
| warm | mieru-in | 64 | p50 | 56.29 | 56.38 | 66.81 | +0.1% | -15.6% |
| warm | mieru-in | 64 | p95 | 65.98 | 65.98 | 76.58 | +0.0% | -13.8% |
| warm | mieru-in | 64 | p99 | 73.06 | 74.73 | 84.75 | +2.3% | -11.8% |
| warm | mieru-in | 4096 | p50 | 72.88 | 72.92 | 85.44 | +0.1% | -14.7% |
| warm | mieru-in | 4096 | p95 | 82.52 | 82.40 | 96.58 | -0.2% | -14.7% |
| warm | mieru-in | 4096 | p99 | 93.50 | 92.02 | 117.06 | -1.6% | -21.4% |
| warm | mieru-out | 64 | p50 | 56.94 | 57.27 | 66.65 | +0.6% | -14.1% |
| warm | mieru-out | 64 | p95 | 66.29 | 66.40 | 75.88 | +0.2% | -12.5% |
| warm | mieru-out | 64 | p99 | 74.42 | 74.46 | 83.60 | +0.1% | -10.9% |
| warm | mieru-out | 4096 | p50 | 73.31 | 73.50 | 85.52 | +0.3% | -14.1% |
| warm | mieru-out | 4096 | p95 | 82.21 | 82.44 | 96.00 | +0.3% | -14.1% |
| warm | mieru-out | 4096 | p99 | 90.83 | 90.31 | 108.31 | -0.6% | -16.6% |
| warm | tuic-in | 64 | p50 | 64.65 | 60.48 | 66.06 | -6.4% | -8.5% |
| warm | tuic-in | 64 | p95 | 75.02 | 70.65 | 74.71 | -5.8% | -5.4% |
| warm | tuic-in | 64 | p99 | 82.77 | 77.50 | 81.75 | -6.4% | -5.2% |
| warm | tuic-in | 4096 | p50 | 82.40 | 80.96 | 85.67 | -1.7% | -5.5% |
| warm | tuic-in | 4096 | p95 | 96.15 | 93.17 | 99.35 | -3.1% | -6.2% |
| warm | tuic-in | 4096 | p99 | 105.85 | 102.81 | 110.42 | -2.9% | -6.9% |
| warm | hysteria2-in | 64 | p50 | 64.21 | 60.83 | 66.23 | -5.3% | -8.1% |
| warm | hysteria2-in | 64 | p95 | 74.56 | 70.92 | 74.56 | -4.9% | -4.9% |
| warm | hysteria2-in | 64 | p99 | 83.77 | 78.44 | 80.83 | -6.4% | -3.0% |
| warm | hysteria2-in | 4096 | p50 | 82.27 | 82.19 | 85.94 | -0.1% | -4.4% |
| warm | hysteria2-in | 4096 | p95 | 95.33 | 94.50 | 99.65 | -0.9% | -5.2% |
| warm | hysteria2-in | 4096 | p99 | 104.44 | 103.83 | 110.08 | -0.6% | -5.7% |

[UDP 回显](protocol-guard-udp-2026-12.csv)每种大小每轮 1,000 包，两个程序交替执行 6 轮，单位为微秒。

| 路径 | 字节 | P50 rill | P50 mihomo | P95 rill | P95 mihomo |
|---|---:|---:|---:|---:|---:|
| mieru-in | 64 | 65.91 | 79.11 | 75.50 | 88.17 |
| mieru-in | 900 | 69.85 | 83.25 | 79.62 | 93.15 |
| mieru-out | 64 | 65.48 | 77.96 | 75.71 | 86.63 |
| mieru-out | 900 | 68.98 | 82.05 | 79.38 | 92.38 |
| tuic-in | 64 | 72.58 | 78.62 | 83.52 | 91.75 |
| tuic-in | 900 | 74.54 | 81.04 | 85.73 | 94.56 |
| hysteria2-in | 64 | 71.83 | 76.78 | 82.25 | 89.65 |
| hysteria2-in | 900 | 73.48 | 78.48 | 84.10 | 91.46 |
| tuic-out | 64 | 69.25 | 78.14 | 78.90 | 90.21 |
| tuic-out | 900 | 70.90 | 80.20 | 81.02 | 92.50 |
| hysteria2-out | 64 | 73.81 | 75.60 | 85.38 | 88.60 |
| hysteria2-out | 900 | 76.08 | 77.34 | 87.48 | 90.50 |

空闲内存用 Darwin 进程 physical footprint 统计，单位为 KiB，取 4 轮中位数。连接分别完成 [4 KiB](protocol-guard-idle4096-2026-12.csv) 或 [64 KiB](protocol-guard-idle65536-2026-12.csv) 回显，保留 16 条、256 条时各采样一次，最后再次回显验证连接可用。

| 路径 | 每连接回显 | 16 条上版 | 16 条新版 | 256 条上版 | 256 条新版 | 256 条增量 |
|---|---|---:|---:|---:|---:|---:|
| mieru-in | 4 KiB | 8,120 | 8,088 | 12,880 | 12,920 | +40 |
| mieru-out | 4 KiB | 8,304 | 8,072 | 12,992 | 12,880 | -112 |
| mieru-in | 64 KiB | 9,544 | 9,488 | 34,880 | 35,456 | +576 |
| mieru-out | 64 KiB | 9,544 | 8,656 | 34,864 | 17,832 | -17,032 |

256 条连接完成 4 KiB 回显后，进程占用与上版相差不超过 112 KiB。完成 64 KiB 回显后，入站增加 576 KiB，出站减少 17,032 KiB。后者受帧长、缓冲区容量和分配器影响，不能据此推断每个连接都能节省相同的字节数。该测试仅测空闲状态，慢消费者导致队列满载时的峰值未计入。

## 验证范围

最终构建通过格式检查、四组 Clippy、工作区文档检查、3,420 项默认套件及补跑测试、8 项分配测试和 17 项独立特性测试。早期一次运行中 HTTP 拨号回退用例超时，保留原断言并将测试线程设为 4 后整套通过。Mieru 的读写交接测试使用单独的读端唤醒器，检查写端触发切换后无需额外网络数据也能唤醒读端。

最终程序先通过 Mieru 双向互通。完整互通套件首次在 WireGuard 多对端用例中等待本地连接超时，原样重跑后得到 135 项 PASS，另有 EasyTier 加密组网测试通过。未确定此次超时的原因。macOS 链接器仍报告将 `__DATA,__common` 的对齐从 0x8000 降至 0x4000。

## 复查

把上版保存为 `$BASE`，将对应版本的 mihomo 放在 PATH 中。下列命令会对每一行使用未经舍入的中位数比较。如果上版高于同轮 mihomo 而新版持平或更慢，`--check-leads` 会列出项目并返回非零退出码。该检查不代替重复测量。

```bash
cargo build --release --locked -p rill-app --features mihomo-protocols
cargo build --release --locked -p rill-bench --example throughput_interleaved
python3 bench/protocol_matrix.py --baseline "$BASE" --rounds 12 \
  --paths tuic-in hysteria2-in mieru-in mieru-out --output target/guard-tcp
python3 bench/protocol_summary.py --baseline --check-leads target/guard-tcp/samples.csv
python3 bench/protocol_matrix.py --baseline "$BASE" --rounds 6 \
  --paths hysteria2-out sudoku-in --output target/guard-control
python3 bench/protocol_summary.py --baseline --check-leads target/guard-control/samples.csv
python3 bench/protocol_matrix.py --baseline "$BASE" --rounds 12 --paths mieru-out mieru-in --output target/guard-confirm
python3 bench/protocol_matrix.py --baseline "$BASE" --rounds 12 --paths tuic-out --output target/guard-tuic-repeat
python3 bench/protocol_matrix.py --baseline "$BASE" --rounds 12 --paths sudoku-out --output target/guard-sudoku-repeat
for sample in confirm tuic-repeat sudoku-repeat
do
  python3 bench/protocol_summary.py --baseline --check-leads "target/guard-$sample/samples.csv"
done
python3 bench/protocol_taskinfo.py --mihomo mihomo --baseline "$BASE" --count 3000 \
  --sizes 64 4096 --paths mieru-in mieru-out tuic-in hysteria2-in --output target/guard-warm.csv
for n in 4096 65536
do
  python3 bench/protocol_taskinfo.py --mihomo mihomo --baseline "$BASE" --idle \
    --idle-bytes "$n" --paths mieru-in mieru-out --output "target/guard-idle$n.csv"
done
for path in mieru-in mieru-out tuic-in hysteria2-in tuic-out hysteria2-out
do
  python3 bench/protocol_udp.py --rounds 6 --path "$path" --output "target/guard-$path.csv"
done
```
