# Mieru 和小包延迟实测，2026-12-29

Mieru 已建立连接的 4 KiB 回显每次约少一次系统调用，入站和出站 P50 分别比上版低 1.0% 和 0.9%。两次吞吐测试中，4 KiB 的 48 轮都快于 mihomo。64 字节延迟与上版基本持平。新连接出站 P99、出站 1 MiB 吞吐和入站 64 MiB 吞吐较上版有回退。

在 Apple M4、macOS 15.6 arm64 上比较三个本地构建。旧版是[上一轮 TLS 和转发优化](protocol-relay-2026-12.md)的最终程序，未重新编译。新版基于该工作区。两版使用 Rust 1.98.1 和 `mihomo-protocols`，沿用默认工作线程数。对照为 mihomo v1.19.36。测试在 IPv4 回环上运行，除内存测试的 DIRECT 对照外，每条路径的另一端均使用 mihomo。结果不代表其他 CPU、Linux 或公网环境。

本轮三份二进制的 SHA-256 如下。此前的工作区构建可用摘要核对，构建命令本身不保证重现相同的字节。

| 程序 | SHA-256 |
|---|---|
| 新版 | `1d020269079a4b2994291331bc5623852e06f0a94467ff050bda799070764182` |
| 上版 | `ae0e4930e88dc1615d24cf840b118ecad3317d526d48285b9145d761a2d5fc66` |
| mihomo | `ab7097e9c93227b6f60db8640b3a5057d87e6120ccaaced8f3a4f2381569618d` |

每个 rill 进程有独立的临时配置目录，两版都能打开日志数据库。之前共享目录的测量受启动顺序影响，本文主表均来自隔离后的完整轮次。Mieru 使用 TCP，关闭多路复用并开启用户名提示校验。

## 改动

- Mieru 直接在接收缓冲区内解析认证后的元数据。与 Sudoku 共用的读取器在最后一个字节交付后立即释放该帧对底层存储的引用。Mieru 在帧边界尝试回收已消费的前缀，避免小连接为可能出现的大帧预分配内存。发送端写完一帧就清空长度，保留缓冲区供下一帧使用。
- Mieru 将首次收到的随机数和加密头合并读取。每个账号只缓存当前时间窗口的 AEAD 上下文，时钟偏差回退不替换缓存。各会话使用独立的随机数和收发序列，继续检查重放。套接字地址以二进制写入，省去 IP 字符串的生成和解析。
- QUIC 监听器每次就绪后连续读取最多 32 个已到达的数据报，没有更多数据时立即返回等待。处理完一批后释放最后一个数据报对共享缓冲区的引用。流写入在释放会话锁后通知发包任务。

## 如何读延迟数据

每条路径按三种程序的六种顺序各运行一轮。每个请求在同一 Python 线程上发送、接收并回显，最终逐字节校验。P50、P95 和 P99 先按轮计算，再分别取六轮中位数。负的延迟变化表示更快。进程计数包括后台任务，CSV 中的 CPU 字段保留 Darwin 计数器原值。

[新连接](protocol-small-fresh-2026-12.csv)每轮建立 150 条连接。每次从连接本地 SOCKS 端口开始计时，到收到并校验首个 4 KiB 回显为止。客户端进程和代理均预热，缓存可跨连接复用。

| mode | path | bytes | metric | before µs | rill µs | mihomo µs | vs before | vs mihomo |
|---|---|---:|---|---:|---:|---:|---:|---:|
| fresh | mieru-in | 4096 | p50 | 224.19 | 219.17 | 328.60 | -2.2% | -33.3% |
| fresh | mieru-in | 4096 | p95 | 267.40 | 263.62 | 424.12 | -1.4% | -37.8% |
| fresh | mieru-in | 4096 | p99 | 455.90 | 397.94 | 703.31 | -12.7% | -43.4% |
| fresh | mieru-out | 4096 | p50 | 302.08 | 253.23 | 343.56 | -16.2% | -26.3% |
| fresh | mieru-out | 4096 | p95 | 364.65 | 366.35 | 429.33 | +0.5% | -14.7% |
| fresh | mieru-out | 4096 | p99 | 379.27 | 460.52 | 657.42 | +21.4% | -29.9% |

[分方向复测](protocol-small-repeat-2026-12.csv)每轮建立 200 条连接，先跑出站，再跑入站。

| mode | path | bytes | metric | before µs | rill µs | mihomo µs | vs before | vs mihomo |
|---|---|---:|---|---:|---:|---:|---:|---:|
| fresh | mieru-out | 4096 | p50 | 324.27 | 322.69 | 355.60 | -0.5% | -9.3% |
| fresh | mieru-out | 4096 | p95 | 359.65 | 366.94 | 413.67 | +2.0% | -11.3% |
| fresh | mieru-out | 4096 | p99 | 372.19 | 395.42 | 629.71 | +6.2% | -37.2% |
| fresh | mieru-in | 4096 | p50 | 222.75 | 217.58 | 357.67 | -2.3% | -39.2% |
| fresh | mieru-in | 4096 | p95 | 254.50 | 254.02 | 445.42 | -0.2% | -43.0% |
| fresh | mieru-in | 4096 | p99 | 407.75 | 411.25 | 714.81 | +0.9% | -42.5% |

把六轮的总耗时和代理进程的 CPU 计数分别累加，再除以实际连接总数。下表 CPU 是每条连接的用户态与内核态计数之和，耗时是包含关闭连接和测试循环开销的每条连接平均用时。

| 路径 | 每轮连接数 | 上版 CPU | 新版 CPU | mihomo CPU | 新版相对上版 | 上版耗时 µs | 新版耗时 µs | mihomo 耗时 µs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| mieru-in | 150 | 1919.04 | 1762.38 | 6576.42 | -8.2% | 236.84 | 229.70 | 358.10 |
| mieru-in | 200 | 1882.15 | 1751.02 | 6392.06 | -7.0% | 232.45 | 228.38 | 368.30 |
| mieru-out | 150 | 2251.19 | 2147.27 | 7652.42 | -4.6% | 304.04 | 288.67 | 368.01 |
| mieru-out | 200 | 2170.87 | 2084.19 | 7643.04 | -4.0% | 299.12 | 292.68 | 368.77 |

两组新连接入站 P50 分别较上版低 2.2% 和 2.3%。出站 P50 分别低 16.2% 和 0.5%，改善幅度不稳定。出站 P99 反而比上版高 21.4% 和 6.2%，P95 也略有升高。两批入站和出站的 P50、P95、P99 均低于 mihomo。

平均每条连接的代理进程 CPU 计数较上版下降，入站为 8.2% 和 7.0%，出站为 4.6% 和 4.0%。出站用户态计数降低 14.0% 和 13.7%，内核态增加 1.0% 和 1.8%。

有两次连续压测未跑完。一次每轮 300 条的出站压力测试在第六轮的 mihomo 样本中等待目标端连接超时。另一次在内存测试后紧接两方向新连接测试，跑到出站第五轮 rill 的第 125 条连接时，等待目标端连接也超时了。当时本机有超过 26,000 条回环 TCP 连接处于 TIME_WAIT。无法确定超时的具体原因。两次均未混入表内。复测将每个方向拆成独立命令，并用其他负载或等待时间隔开两批新连接。

[已建立连接](protocol-small-warm-2026-12.csv)每轮在同一条连接上依次回显 5,000 条消息。下表展示各档 P50 和 4 KiB 的 P95。完整 P95 和 P99 可由复现命令生成。

| mode | path | bytes | metric | before µs | rill µs | mihomo µs | vs before | vs mihomo |
|---|---|---:|---|---:|---:|---:|---:|---:|
| warm | mieru-in | 64 | p50 | 56.00 | 55.94 | 67.38 | -0.1% | -17.0% |
| warm | mieru-in | 1024 | p50 | 62.00 | 61.85 | 73.23 | -0.2% | -15.5% |
| warm | mieru-in | 4096 | p50 | 73.48 | 72.75 | 86.19 | -1.0% | -15.6% |
| warm | mieru-in | 4096 | p95 | 82.58 | 81.73 | 96.62 | -1.0% | -15.4% |
| warm | mieru-out | 64 | p50 | 56.62 | 56.60 | 66.65 | -0.0% | -15.1% |
| warm | mieru-out | 1024 | p50 | 63.02 | 62.85 | 73.31 | -0.3% | -14.3% |
| warm | mieru-out | 4096 | p50 | 74.25 | 73.58 | 86.29 | -0.9% | -14.7% |
| warm | mieru-out | 4096 | p95 | 83.67 | 83.06 | 96.83 | -0.7% | -14.2% |
| warm | tuic-in | 64 | p50 | 63.96 | 64.08 | 64.67 | +0.2% | -0.9% |
| warm | tuic-in | 1024 | p50 | 66.35 | 66.54 | 66.77 | +0.3% | -0.3% |
| warm | tuic-in | 4096 | p50 | 82.52 | 81.73 | 84.33 | -1.0% | -3.1% |
| warm | tuic-in | 4096 | p95 | 96.52 | 96.73 | 98.02 | +0.2% | -1.3% |
| warm | hysteria2-in | 64 | p50 | 65.06 | 63.90 | 66.08 | -1.8% | -3.3% |
| warm | hysteria2-in | 1024 | p50 | 67.56 | 66.38 | 67.81 | -1.8% | -2.1% |
| warm | hysteria2-in | 4096 | p50 | 82.90 | 82.19 | 85.75 | -0.9% | -4.2% |
| warm | hysteria2-in | 4096 | p95 | 96.85 | 96.17 | 100.77 | -0.7% | -4.6% |
| warm | vless-out | 64 | p50 | 47.75 | 47.88 | 46.25 | +0.3% | +3.5% |
| warm | vless-out | 1024 | p50 | 50.19 | 50.15 | 48.17 | -0.1% | +4.1% |
| warm | vless-out | 4096 | p50 | 53.50 | 53.35 | 51.52 | -0.3% | +3.6% |
| warm | vless-out | 4096 | p95 | 62.15 | 61.90 | 60.00 | -0.4% | +3.2% |
| warm | trojan-in | 64 | p50 | 47.10 | 47.25 | 46.29 | +0.3% | +2.1% |
| warm | trojan-in | 1024 | p50 | 50.21 | 50.33 | 48.35 | +0.2% | +4.1% |
| warm | trojan-in | 4096 | p50 | 53.27 | 53.17 | 51.17 | -0.2% | +3.9% |
| warm | trojan-in | 4096 | p95 | 61.62 | 61.58 | 59.42 | -0.1% | +3.6% |

64 字节时，Mieru 入站和出站的 P50 均与上版接近，原来相对 mihomo 的优势得以保留。4 KiB 入站和出站的 P50 较上版分别降低 1.0% 和 0.9%，相对 mihomo 低 15.6% 和 14.7%。出站 P99 从 91.92 变为 91.96 µs，基本持平。以每轮进程计数除以消息数再取中位数，4 KiB 入站每次回显的 Unix 系统调用从 8.30 次降到 7.27 次，出站从 8.44 次降到 7.44 次。

TUIC 和 Hysteria2 入站的 4 KiB P50 较上版分别降低 1.0% 和 0.9%，TUIC 的 64 字节和 1 KiB P50 分别上升 0.2% 和 0.3%。两条 TLS 对照路径 VLESS 出站和 Trojan 入站的 4 KiB P50 仍比 mihomo 高 3.6% 和 3.9%。本轮没有改动 TLS、通用转发或工作线程数。

## TCP 吞吐

[逐轮 TCP 计时](protocol-small-tcp-2026-12.csv)来自 Rust 基准。每条路径运行十二轮，六种顺序各两轮。数值为 Gbit/s 中位数，越高越好。4 KiB 逐条等待回显，1 MiB 每轮开十条连接，64 MiB 每轮一条连接。后两档并发读写。TCP 吞吐计入收发两程，和上方逐请求延迟分开解读。

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| mieru-out | 4KiB_x10000 | 0.877 | 0.891 | 0.746 | +1.5% | +19.4% | 12/12 |
| mieru-out | 1MiB_x10 | 5.814 | 5.695 | 6.107 | -2.0% | -6.7% | 2/12 |
| mieru-out | 64MiB | 7.818 | 7.863 | 7.608 | +0.6% | +3.4% | 10/12 |
| mieru-in | 4KiB_x10000 | 0.884 | 0.894 | 0.744 | +1.0% | +20.1% | 12/12 |
| mieru-in | 1MiB_x10 | 6.544 | 6.565 | 6.154 | +0.3% | +6.7% | 12/12 |
| mieru-in | 64MiB | 7.468 | 7.320 | 7.592 | -2.0% | -3.6% | 1/12 |
| tuic-in | 4KiB_x10000 | 0.650 | 0.657 | 0.774 | +1.0% | -15.1% | 0/12 |
| tuic-in | 1MiB_x10 | 3.613 | 3.581 | 3.551 | -0.9% | +0.8% | 8/12 |
| tuic-in | 64MiB | 3.667 | 3.743 | 3.796 | +2.1% | -1.4% | 5/12 |
| hysteria2-in | 4KiB_x10000 | 0.653 | 0.657 | 0.761 | +0.6% | -13.7% | 0/12 |
| hysteria2-in | 1MiB_x10 | 3.461 | 3.419 | 3.460 | -1.2% | -1.2% | 3/12 |
| hysteria2-in | 64MiB | 3.470 | 3.470 | 3.391 | -0.0% | +2.3% | 9/12 |

[交换路径顺序复测 Mieru](protocol-small-confirm-2026-12.csv)，每条路径再跑十二轮。

| path | workload | before | rill | mihomo | vs before | vs mihomo | wins vs mihomo |
|---|---|---:|---:|---:|---:|---:|---:|
| mieru-in | 4KiB_x10000 | 0.889 | 0.898 | 0.755 | +1.0% | +18.8% | 12/12 |
| mieru-in | 1MiB_x10 | 6.685 | 6.565 | 6.131 | -1.8% | +7.1% | 12/12 |
| mieru-in | 64MiB | 7.445 | 7.285 | 7.627 | -2.1% | -4.5% | 0/12 |
| mieru-out | 4KiB_x10000 | 0.874 | 0.886 | 0.748 | +1.4% | +18.5% | 12/12 |
| mieru-out | 1MiB_x10 | 5.920 | 5.835 | 6.162 | -1.4% | -5.3% | 1/12 |
| mieru-out | 64MiB | 7.862 | 7.992 | 7.722 | +1.7% | +3.5% | 12/12 |

Mieru 4 KiB 逐条回显，两组入站和出站共 48 轮均领先 mihomo，吞吐中位数较上版提高 1.0% 至 1.5%。入站 64 MiB 两组较上版低 2.0% 和 2.1%，较 mihomo 低 3.6% 和 4.5%。出站 1 MiB 较上版低 2.0% 和 1.4%，较 mihomo 低 6.7% 和 5.3%。后两项均有重复出现的回退，尚未达到目标。

TUIC 和 Hysteria2 的 4 KiB 连续回显吞吐分别低于 mihomo 15.1% 和 13.7%。这里由 Rust 测试程序驱动回显，与 Python 单线程逐包测量的相对排名不同。两种结果均保留，无法据此断言 QUIC 小包已全面领先。

为定位大包差距，另用精简构建对比直接把密文写进输出尾部、延长已消费帧的生存期、跳过手动回收、写完后移动缓冲区起点、为大帧预留更多空间。没有一项能把入站 64 MiB 和出站 1 MiB 的差距同时补齐。最终构建保留安全的原地加密接口和按需扩容策略。

## UDP 往返

[逐轮 UDP 计时](protocol-small-udp-2026-12.csv)使用已预热的关联，每方向每档各六轮，每轮校验 1,000 次回显，按两种程序交替顺序运行。单位为微秒，越低越好。这组只对照 mihomo。

| 路径 | 字节 | P50 rill | P50 mihomo | P95 rill | P95 mihomo |
|---|---:|---:|---:|---:|---:|
| mieru-in | 64 | 66.31 | 78.54 | 76.77 | 88.12 |
| mieru-in | 900 | 69.97 | 82.42 | 80.56 | 92.19 |
| mieru-out | 64 | 65.04 | 77.74 | 75.40 | 87.02 |
| mieru-out | 900 | 68.70 | 81.98 | 78.58 | 92.10 |
| tuic-in | 64 | 72.16 | 78.02 | 82.75 | 91.25 |
| tuic-in | 900 | 73.96 | 80.29 | 85.12 | 93.75 |
| hysteria2-in | 64 | 70.83 | 77.32 | 81.35 | 91.15 |
| hysteria2-in | 900 | 72.83 | 79.32 | 83.96 | 93.35 |
| sudoku-in | 64 | 63.03 | 69.25 | 71.54 | 77.15 |
| sudoku-in | 900 | 81.04 | 91.62 | 90.56 | 100.12 |
| sudoku-out | 64 | 60.08 | 67.88 | 69.31 | 75.77 |
| sudoku-out | 900 | 79.08 | 90.63 | 88.44 | 99.08 |

这六条路径的十二组 P50、P95 中位数均低于 mihomo。Mieru 64 字节入站和出站的 P50 分别低约 15.6% 和 16.3%。这里的 Mieru 使用 TCP 承载 UDP，测试不覆盖丢包或拥塞环境。

## 内存和验证

[物理内存](protocol-small-idle-2026-12.csv)以 KiB 为单位。每条连接发送并校验 4 KiB，排空后保持打开。分别在 16 条和 256 条连接时用 macOS 的 ri_phys_footprint 采样。四轮交错测量，取中位数。

| 路径 | 旧版 16 条 | 新版 16 条 | 旧版 256 条 | 新版 256 条 | 256 条差值 |
|---|---:|---:|---:|---:|---:|
| mieru-in | 8,256 | 8,208 | 13,448 | 13,408 | -40 |
| mieru-out | 8,104 | 8,200 | 13,344 | 13,264 | -80 |

[内存对照](protocol-small-control-2026-12.csv)加入只经本地 SOCKS 和 DIRECT 的对照，沿用相同的采样程序。

| 路径 | 旧版 16 条 | 新版 16 条 | 旧版 256 条 | 新版 256 条 | 256 条差值 |
|---|---:|---:|---:|---:|---:|
| direct | 7,864 | 7,816 | 9,872 | 9,784 | -88 |
| mieru-in | 8,160 | 8,096 | 13,488 | 13,288 | -200 |
| mieru-out | 8,112 | 8,128 | 13,392 | 13,320 | -72 |

修正测试环境前，两版 rill 共用一个日志目录。[日志库](../../crates/rill-common/src/logbook/store.rs)对写入加独占锁。在 256 条 DIRECT 空闲连接下，新版先启动时比上版多用 1,248 KiB，交换二进制启动顺序后，上版反而多用 1,376 KiB。现在[对照程序](../../bench/protocol_interleaved.py)为两版分别设置临时 XDG_CONFIG_HOME。上表仅列出独立目录下的结果。

格式、四组 Clippy、工作区文档、分配回归和默认测试通过。新增测试覆盖分片、截断、认证失败、会话隔离、时间窗口轮换、地址长度边界、部分读取和写入背压。真实对端互通脚本覆盖同账号八路并发和跨帧传输。完整重跑记录了 135 条 PASS，另有 EasyTier 回环测试通过。首次运行和一次单独复测中 WireGuard 出现过超时，后续单独和整套重跑均通过，偶发原因未定位。

## 复现

设置 `RILL_BEFORE` 为上轮保留的二进制路径，`MIHOMO_BIN` 为对照程序路径。延迟和内存采样使用 macOS 的 libproc。使用未占用的输出路径。

在本机连续运行多批测试时，另一次 VLESS 内存复测曾在连接本地 SOCKS 端口时返回 `EADDRNOTAVAIL`。若出现此错误，先等本地临时端口释放，再重跑完整批次。下列命令中插入的等待不计入任何样本。

```sh
cargo build --release --locked -p rill-app --features mihomo-protocols
cargo build --release --locked -p rill-bench --example throughput_interleaved
MIHOMO_BIN="$MIHOMO_BIN" bash tests/protocol_interop.sh
fresh_echo() {
  python3 -B bench/protocol_taskinfo.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
    --fresh --sizes 4096 --count "$1" --paths "$2" --output "target/small-$1-$2.csv"
  python3 -B bench/protocol_summary.py "target/small-$1-$2.csv"
}
python3 -B bench/protocol_taskinfo.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --idle --paths direct mieru-in mieru-out --output target/small-control.csv
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --rounds 12 --paths mieru-out mieru-in tuic-in hysteria2-in --output target/small-tcp
python3 -B bench/protocol_summary.py --baseline target/small-tcp/samples.csv
fresh_echo 150 mieru-in
python3 -B bench/protocol_taskinfo.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --sizes 64 1024 4096 --count 5000 --paths mieru-in mieru-out tuic-in hysteria2-in vless-out trojan-in \
  --output target/small-warm.csv
python3 -B bench/protocol_summary.py target/small-warm.csv
fresh_echo 200 mieru-out
python3 -B bench/protocol_matrix.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --rounds 12 --paths mieru-in mieru-out --output target/small-confirm
python3 -B bench/protocol_summary.py --baseline target/small-confirm/samples.csv
fresh_echo 200 mieru-in
for path in mieru-in mieru-out tuic-in hysteria2-in sudoku-in sudoku-out; do
  python3 -B bench/protocol_udp.py --mihomo "$MIHOMO_BIN" --path "$path" --rounds 6 --output "target/$path.csv"
done
python3 -B bench/protocol_taskinfo.py --mihomo "$MIHOMO_BIN" --baseline "$RILL_BEFORE" \
  --idle --paths mieru-in mieru-out --output target/small-idle.csv
sleep 35
fresh_echo 150 mieru-out
```
