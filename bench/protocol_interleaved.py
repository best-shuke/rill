"""Compare proxy clients or servers via a common mihomo peer on loopback.

Build rill-bench's throughput_interleaved example first. Run from repo root.
"""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from named_inbound_interop import IP, UUID, port, run_process, identity


PROTOCOLS = ("ss", "trojan", "vless", "vmess", "anytls", "snell", "socks5", "http",
             "tuic", "hysteria2", "shadowquic", "naive", "trusttunnel", "mieru", "sudoku")


@contextmanager
def endpoints(args, root, *, udp=False, pids=None):
    protocol, _, role = args.path.partition("-")
    quic = protocol in ("tuic", "hysteria2", "shadowquic")
    listener_type = {"ss": "shadowsocks", "socks5": "socks"}.get(protocol, protocol)
    if protocol == "shadowquic":
        listener = {"users": [{"username": "alice", "password": "localonly"}],
                    "alpn": ["h3"], "jls-upstream": {"addr": f"{IP}:{port()}", "sni": "localhost"}}
        node = dict(username="alice", password="localonly", sni="localhost", alpn=["h3"])
    elif protocol in ("direct", "http", "socks5"):
        listener, node = {}, {}
    elif quic:
        tls = identity(root)
        listener = dict(users={UUID: "test"}, alpn=["h3"], **tls)
        node = dict(password="test", sni="localhost", alpn=["h3"], **{"skip-cert-verify": True})
        if protocol == "tuic":
            node["uuid"] = UUID
    elif protocol == "mieru":
        listener = dict(transport="TCP", users={"alice": "localonly"},
                        **{"user-hint-is-mandatory": True})
        node = dict(transport="TCP", username="alice", password="localonly",
                    multiplexing="MULTIPLEXING_OFF")
    elif protocol == "sudoku":
        common = {"key": "localonly", "enable-pure-downlink": True,
                  "table-type": "prefer_entropy", "aead-method": "chacha20-poly1305"}
        listener = {**common, "disable-http-mask": True}
        node = {**common, "http-mask": False}
    elif protocol == "ss":
        listener = node = dict(cipher="aes-128-gcm", password="localonly")
    elif protocol == "snell":
        listener = node = dict(psk="snell-localonly", version=4)
    elif protocol == "vless":
        listener = dict(users=[dict(username="local", uuid=UUID)], **identity(root))
        node = dict(uuid=UUID, tls=True, sni="localhost", **{"skip-cert-verify": True})
    elif protocol in ("anytls", "trojan"):
        users = ({"local": "localonly"} if protocol == "anytls"
                 else [dict(username="local", password="localonly")])
        listener = dict(users=users, **identity(root))
        node = dict(password="localonly", sni="localhost", **{"skip-cert-verify": True})
    elif protocol == "vmess":
        listener = dict(users=[dict(username="local", uuid=UUID, alterId=0)])
        node = dict(uuid=UUID, alterId=0, cipher="aes-128-gcm")
    else:
        tls = identity(root)
        listener = dict(network=["tcp"], users=[dict(username="local", password="test")], **tls)
        node = dict(username="local", password="test", sni="localhost")
        if protocol == "naive":
            node.update(ca=tls["certificate"], protocol="https")
        else:
            # Loopback fixture with a temporary self-signed certificate.
            node["skip-cert-verify"] = True

    if udp:
        node = {**node, "udp": True}
        if protocol in ("ss", "socks5", "snell"):
            listener = {**listener, "udp": True}
        if protocol == "naive":
            node.update({"udp-over-tcp": True, "udp-over-tcp-version": 2})
        if protocol == "tuic":
            node["udp-relay-mode"] = "native"

    with ExitStack() as processes:
        def launch(binary, name, config, ready, workers=None):
            home = root / name
            home.mkdir()
            path = home / "config.yaml"
            path.write_text(json.dumps({"log-level": "error", **config}))
            options = ["-d", home] if binary == args.mihomo else []
            # Only the first process can open a shared logbook. Give each
            # rill its own directory so both builds pay the same startup cost
            # and the benchmark never writes to the user's logbook.
            env = os.environ.copy()
            if binary != args.mihomo:
                env['XDG_CONFIG_HOME'] = str(home.resolve())
            if workers:
                env['TOKIO_WORKER_THREADS'] = str(workers)
            process = processes.enter_context(run_process([binary, *options, "-f", path], ready, env=env))
            if pids is not None:
                pids[name] = process.pid

        addresses = []
        variants = [(args.rill, None), (args.mihomo, None)]
        if args.compare_workers:
            variants.append((args.rill, args.compare_workers))
        elif getattr(args, "baseline", None):
            variants.append((args.baseline, None))
        for i, (binary, workers) in enumerate(variants):
            if protocol == "direct":
                # One mixed listener, no intermediate proxy. Keep the same
                # SOCKS5 dial, echo server and timing as the two-hop paths.
                mixed = port()
                launch(binary, f"client-{i}", {
                    "mixed-port": mixed, "rules": ["MATCH,DIRECT"],
                }, mixed, workers)
                addresses.append(f"{IP}:{mixed}")
                continue
            if role == "in" or i == 0:
                listen = port()
                ready = port() if quic else listen
                launch(binary if role == "in" else args.mihomo, f"server-{i}", {
                    **({"mixed-port": ready} if quic else {}),
                    "listeners": [dict(name="bench", type=listener_type, listen=IP, port=listen,
                                       **listener)],
                    "rules": ["MATCH,DIRECT"],
                }, ready, workers if role == "in" else None)
            if protocol == "trusttunnel" and role == "out" and binary != args.mihomo:
                # mihomo wraps its prior-knowledge HTTP/2 listener in TLS
                # without selecting an ALPN protocol.
                node = {**node, "h2-prior-knowledge": True}
            elif protocol == "trusttunnel":
                node.pop("h2-prior-knowledge", None)
            mixed = port()
            launch(args.mihomo if role == "in" else binary, f"client-{i}", {
                "mixed-port": mixed,
                "proxies": [dict(name="hop", type=protocol, server=IP, port=listen, **node)],
                "rules": ["MATCH,hop"],
            }, mixed, workers if role == "out" else None)
            addresses.append(f"{IP}:{mixed}")
        yield addresses


def compare(args, root):
    with endpoints(args, root) as addresses:
        raw = subprocess.check_output([args.bench, *addresses, "--rounds", str(args.rounds)])
    records = json.loads(raw)
    if len(records) != args.rounds * len(addresses):
        raise RuntimeError("unexpected sample count")
    args.output.write_bytes(raw)
    labels = ["workload", "rill Gbps", "mihomo Gbps"]
    if args.compare_workers:
        labels.append(f"rill ({args.compare_workers} workers) Gbps")
    elif args.baseline:
        labels.append("baseline rill Gbps")
    print(*labels, sep="\t")
    for i, row in enumerate(records[0]["throughput"]):
        figures = [statistics.median(r["throughput"][i]["gbps"] for r in records
                                     if r["variant"] == v) for v in range(len(addresses))]
        print(row["label"], *(f"{v:.3f}" for v in figures), sep="\t")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rill", default="target/release/rill")
    parser.add_argument("--bench", default="target/release/examples/throughput_interleaved")
    parser.add_argument("--mihomo", required=True)
    parser.add_argument("--path", choices=["direct"] + [
        f"{proto}-{role}" for proto in PROTOCOLS for role in ("in", "out")
    ], default="naive-out")
    parser.add_argument("--rounds", type=int, default=12)
    extra = parser.add_mutually_exclusive_group()
    extra.add_argument("--baseline", help="include an earlier rill binary as the third variant")
    extra.add_argument("--compare-workers", type=int,
                        help="also run rill with this number of Tokio workers")
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    if options.rounds <= 0 or options.rounds % 2:
        parser.error("use a positive even number of rounds")
    if options.compare_workers is not None and (options.compare_workers < 1 or options.rounds % 6):
        parser.error("three-way comparisons require positive workers and a multiple of six rounds")
    if options.baseline and options.rounds % 6:
        parser.error("three-way comparisons require a multiple of six rounds")
    with tempfile.TemporaryDirectory() as tmp:
        compare(options, Path(tmp))
