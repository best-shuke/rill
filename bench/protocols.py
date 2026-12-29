#!/usr/bin/env python3
"""Run the same W1/W2 workloads on each binary in rotating order.

Run from the repository root. Keep W3 separate so its TIME_WAIT sockets
cannot perturb the following VLESS and latency measurements.
"""
import argparse
import json
import statistics
import subprocess
from collections import defaultdict
from pathlib import Path


def run(args):
    binaries = {"rill": args.rill, "mihomo": args.mihomo}
    if args.baseline:
        binaries["baseline"] = args.baseline
    args.output.mkdir(parents=True, exist_ok=False)
    rows = defaultdict(lambda: defaultdict(list))
    order = list(binaries)
    for i in range(args.rounds):
        for name in order:
            # In single-binary mode rill-bench always calls the JSON fields
            # rust/rust_proxied. Keep the actual executable's -v in the JSON.
            for workload in ("throughput", "latency"):
                out = args.output / f"{name}-{i + 1}-{workload}.json"
                subprocess.run([
                    args.bench, "--rust-binary", binaries[name],
                    "--proxy-config", "config-bench-vless.yaml",
                    "--singbox-binary", args.sing_box, "--only", workload,
                    "--latency-iterations", str(args.iterations),
                    "--output", str(out),
                ], check=True)
                report = json.loads(out.read_text())
                for leg, field in (("direct", "rust"), ("vless", "rust_proxied")):
                    result = report[field]
                    if workload == "throughput":
                        if len(result["throughput"]) != 3:
                            raise ValueError(f"missing W1 results in {out}")
                        for entry in result["throughput"]:
                            rows[leg, entry["label"] + " Gbps"][name].append(entry["gbps"])
                        rows[leg, "RSS idle MiB"][name].append(result["rss_idle_bytes"] / 2**20)
                    else:
                        for metric in ("p50_us", "p95_us", "p99_us"):
                            rows[leg, metric][name].append(result["latency"][metric])
        order = order[1:] + order[:1]

    print("leg", "metric", *binaries, sep="\t")
    for (leg, metric), samples in rows.items():
        medians = [statistics.median(samples[name]) for name in binaries]
        print(leg, metric, *(f"{v:.2f}" for v in medians), sep="\t")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", default="target/release/rill-bench")
    parser.add_argument("--rill", default="target/release/rill")
    parser.add_argument("--mihomo", required=True)
    parser.add_argument("--sing-box", required=True)
    parser.add_argument("--baseline", help="Optional pre-change rill executable")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--iterations", type=int, default=300)
    parser.add_argument("--output", type=Path, required=True, help="New directory for raw JSON")
    options = parser.parse_args()
    if min(options.rounds, options.iterations) < 1:
        parser.error("--rounds and --iterations must be positive")
    run(options)
