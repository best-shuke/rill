# Protocol measurements, 2026-12-28

## Direct and VLESS

Host running macOS arm64, loopback only. The comparison uses Rust 1.98.1
`--release --locked`, base revision `dec0f3e`, this checkout with the
[GOST relay changes](../mihomo-protocols.md), mihomo v1.19.36 darwin-arm64
and sing-box 1.14.0. The mixed listener receives SOCKS5 CONNECT requests.
Direct uses `config-bench.yaml`. Plain VLESS uses `config-bench-vless.yaml`
and a local sing-box server. The direct and VLESS runs exclude TLS, TUN, DNS,
GOST throughput, a real WAN, or another OS.

### Throughput with warm processes

Medians in Gbit/s, counting upload plus echo. Each proxy had a separate
loopback port and remained up for one warmup and 12 measured rounds.
The existing `throughput_interleaved` example cycled through all six
orders twice. The 1 MiB row uses ten sequential connections.

| Path | Payload | Base rill | Updated rill | mihomo |
|---|---|---:|---:|---:|
| Direct | 4 KiB × 10,000 | 2.015 | 2.024 | 1.998 |
| Direct | 1 MiB × 10 | 33.389 | 33.335 | 31.581 |
| Direct | 64 MiB | 38.730 | 40.025 | 42.959 |
| VLESS | 4 KiB × 10,000 | 1.234 | 1.233 | 1.272 |
| VLESS | 1 MiB × 10 | 21.323 | 21.437 | 19.911 |
| VLESS | 64 MiB | 27.669 | 27.791 | 28.481 |

#### Relay scheduling experiment

A second set of 12 interleaved rounds compared the updated build with a
macOS variant that yielded when the remaining copy budget fell below
16 KiB per active direction. The variant improved direct 64 MiB throughput
from 39.841 to 40.773 Gbit/s, but reduced VLESS 1 MiB from 20.944 to
19.781 and VLESS 64 MiB from 28.201 to 27.606 Gbit/s. The change was
reverted. The existing per-poll budget and allocation policy remain intact.

### Connection latency and memory

Separate processes for W1 and W2, rotating the starting binary across
three rounds. Each W2 sample includes 300 SOCKS5 connections through the
first echoed byte. The table gives the median of each run's percentiles
in microseconds. RSS is the median before the W1 warmup, in MiB.

| Path | Metric | Base rill | Updated rill | mihomo |
|---|---|---:|---:|---:|
| Direct | p50 | 172.38 | 169.71 | 194.00 |
| Direct | p95 | 331.88 | 332.83 | 352.71 |
| Direct | p99 | 386.54 | 431.33 | 443.88 |
| Direct | Idle RSS | 11.86 | 12.25 | 31.59 |
| VLESS | p50 | 227.83 | 220.54 | 231.88 |
| VLESS | p95 | 361.54 | 375.21 | 396.17 |
| VLESS | p99 | 438.42 | 442.83 | 521.46 |
| VLESS | Idle RSS | 13.34 | 13.28 | 31.55 |

The SOCKS5 handshake combines reads and eliminates the intermediate
domain String. VLESS now encodes ordinary requests in fixed storage, and
its UDP sender reuses a frame buffer with the same implementation as GOST.
These changes mainly affect setup and datagrams. The direct p99 was higher
than the base in this short run. Only three samples per run contribute to
the slowest 1%, so tail changes warrant a longer run.

The three-round W1 measurements were noisier. In particular, the updated
64 MiB medians were 38.19 and 26.81 Gbit/s for direct and VLESS, against
42.11 and 30.56 for mihomo. Both methods show room for improvement on
large transfers. Small differences are within run-to-run variation.

An early W3 attempt exhausted local ephemeral ports. Those results are
excluded. The updated connection-rate counter checks the echo byte and
reports failures and timeouts separately. A one-second sanity run with
one worker recorded six dial or echo failures for rill and none for
mihomo. This run overlapped compilation, so it is also excluded.
After compilation an isolated rill run completed 8,053 echoes with one
failure and zero echo timeouts. The failure counter cannot distinguish
local port exhaustion from peer I/O errors. No W3 comparison is claimed.

### Direct and VLESS reproduction

Save the pre-change executable separately for the optional baseline
argument. Run from the repository root with free ports 17890 and 17893.

```sh
cargo build --release --locked -p rill-app -p rill-bench
python3 bench/protocols.py --mihomo "$MIHOMO_BIN" --sing-box "$SINGBOX_BIN" \
  --baseline "$BASELINE_BIN" --output target/protocol-samples
```

The script preserves the raw JSON for each W1 and W2 run, including the
tested executable's version. For the longer throughput comparison start
the three proxies on distinct ports with otherwise identical configs,
then run the warm driver once per path. Use the same VLESS peer for all
three processes on the proxied path.

```sh
cargo build --release --locked -p rill-bench --example throughput_interleaved
target/release/examples/throughput_interleaved \
  127.0.0.1:18390 127.0.0.1:18391 127.0.0.1:18392 --rounds 12
```

## Naive, VMess and TrustTunnel

The same macOS arm64 host uses one warmup per variant and 12 measured
rounds per path. The driver alternates which variant goes first each
round. Throughput counts both the upload and the echo. The SOCKS client,
local tunnel peer and echo service all consume resources on this host.

For outbound Naive, rill and mihomo connect to one mihomo v1.19.36 server
using HTTP/2 CONNECT over TLS. Both clients trust the same temporary
certificate for localhost. The second batch measured 0.916, 11.835 and
15.326 Gbit/s for rill against 0.828, 6.344 and 7.199 for mihomo, in
order of increasing payload size.

For each inbound path, two separate mihomo processes provide the SOCKS
ports. One forwards to the rill server and the other to the mihomo
server. Both servers use DIRECT. VMess uses AES-128-GCM without an
outer TLS layer. Naive and TrustTunnel both use HTTP/2 over TLS with
one shared temporary certificate. The two TrustTunnel benchmark clients
skip certificate verification on loopback. The benchmark covers warm
TCP throughput only. It does not establish UDP performance, concurrency
limits, WAN behavior or the cost of cold TLS connections.

The third batch added VMess and TrustTunnel listeners. Its release binary
was 18,246,672 bytes on this host, up from 17,535,120 after the first
batch. The table reports medians for this build. The last column counts
paired rounds where rill had the higher throughput. The
[raw timings](protocols-2026-12.csv) preserve run order within each path.
For Gbit/s, divide twice the payload bytes by elapsed seconds and 10⁹.

| Role | Payload | rill Gbit/s | mihomo Gbit/s | Difference | Rounds ahead |
|---|---|---:|---:|---:|---:|
| VMess inbound | 4 KiB × 10,000 | 1.193 | 1.210 | -1.4% | 3/12 |
| VMess inbound | 1 MiB × 10 | 17.288 | 14.865 | +16.3% | 12/12 |
| VMess inbound | 64 MiB | 21.089 | 19.908 | +5.9% | 10/12 |
| TrustTunnel inbound | 4 KiB × 10,000 | 0.933 | 0.912 | +2.3% | 12/12 |
| TrustTunnel inbound | 1 MiB × 10 | 11.532 | 10.143 | +13.7% | 12/12 |
| TrustTunnel inbound | 64 MiB | 13.705 | 12.742 | +7.6% | 11/12 |
| Naive inbound | 4 KiB × 10,000 | 0.850 | 0.818 | +3.9% | 12/12 |
| Naive inbound | 1 MiB × 10 | 6.822 | 6.097 | +11.9% | 12/12 |
| Naive inbound | 64 MiB | 7.740 | 6.990 | +10.7% | 12/12 |
| Naive outbound | 4 KiB × 10,000 | 0.918 | 0.819 | +12.1% | 12/12 |
| Naive outbound | 1 MiB × 10 | 11.580 | 6.095 | +90.0% | 10/12 |
| Naive outbound | 64 MiB | 14.733 | 7.007 | +110.2% | 12/12 |

The median was higher for rill in 11 of these 12 combinations. VMess
small messages were 1.4% behind. Small differences can change with
run order and scheduling. These four paths share code and the same
loopback environment, so the count cannot predict overall parity.
The direct and VLESS measurements above used an earlier build.

### Reproduction

The Python driver requires OpenSSL and the release binaries. Keep other
builds and benchmarks idle during the run. The JSON files contain the
individual samples, with variant 0 for rill and variant 1 for mihomo.

```sh
cargo build --release --locked -p rill-app
cargo build --release --locked -p rill-bench --example throughput_interleaved
for workload in naive-out naive-in vmess-in trusttunnel-in; do
  python3 -B bench/protocol_interleaved.py --mihomo "$MIHOMO_BIN" \
    --path "$workload" --output "target/$workload.json"
done
```

## TUIC and Hysteria2

Measurements from 29 December on the same macOS arm64 host, with
mihomo v1.19.36 as the common peer. Each inbound comparison uses a
mihomo client against the two listeners. Each outbound comparison uses
a shared mihomo listener. Both paths use the same loopback SOCKS5 entry,
temporary TLS identity and bidirectional TCP echo. TUIC uses v5 with a
UUID and password. Hysteria2 runs without Salamander. The local clients
skip certificate verification for this temporary fixture.

The table uses the median of eight alternating rounds after warmup.
Each cell counts bytes in both directions. The [CSV](protocols-2026-12.csv)
includes the raw durations. Margins below a few percent are susceptible
to run-to-run noise.

| Role | Payload | rill Gbit/s | mihomo Gbit/s | Difference | Rounds ahead |
|---|---|---:|---:|---:|---:|
| TUIC outbound | 4 KiB × 10,000 | 0.853 | 0.767 | +11.2% | 8/8 |
| TUIC outbound | 1 MiB × 10 | 4.625 | 3.429 | +34.9% | 8/8 |
| TUIC outbound | 64 MiB | 4.848 | 3.785 | +28.1% | 8/8 |
| TUIC inbound | 4 KiB × 10,000 | 0.663 | 0.735 | -9.8% | 0/8 |
| TUIC inbound | 1 MiB × 10 | 3.449 | 3.258 | +5.9% | 8/8 |
| TUIC inbound | 64 MiB | 3.528 | 3.566 | -1.1% | 3/8 |
| Hysteria2 outbound | 4 KiB × 10,000 | 0.814 | 0.777 | +4.7% | 8/8 |
| Hysteria2 outbound | 1 MiB × 10 | 3.711 | 3.385 | +9.6% | 8/8 |
| Hysteria2 outbound | 64 MiB | 3.617 | 3.432 | +5.4% | 8/8 |
| Hysteria2 inbound | 4 KiB × 10,000 | 0.658 | 0.736 | -10.6% | 0/8 |
| Hysteria2 inbound | 1 MiB × 10 | 3.280 | 3.150 | +4.1% | 6/8 |
| Hysteria2 inbound | 64 MiB | 3.232 | 3.147 | +2.7% | 7/8 |

rill led in 9 of these 12 medians. Both inbound paths still trail on
the small echo workload. No data here measures UDP goodput, long-haul
latency, loss recovery or simultaneous clients.

The driver drains up to 32 packets per wake and uses path MTU discovery.
The Hysteria2 driver reuses a packet buffer for stream reads and received
datagrams. An experiment delivering each inbound packet directly under
the connection lock improved small echoes but reduced large-transfer
throughput. The retained implementation splits disjoint datagrams from
the receive buffer and batches processing in the session task.

```sh
cargo build --release --locked -p rill-app
cargo build --release --locked -p rill-bench --example throughput_interleaved
for workload in tuic-out tuic-in hysteria2-out hysteria2-in; do
  python3 -B bench/protocol_interleaved.py --mihomo "$MIHOMO_BIN" \
    --rounds 8 --path "$workload" --output "target/$workload.json"
done
```
