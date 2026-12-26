"""Loopback desktop acceptance check. Optional second binary is a mihomo reference."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    def do_CONNECT(self):
        # Emulate a slow outbound setup, then serve the tunneled GET locally.
        time.sleep(0.25)
        self.send_response_only(200, "Connection established")
        self.end_headers()
        self.handle_one_request()

    def do_GET(self):
        if self.server.delay:
            time.sleep(self.server.delay)
        self.send_response(200)
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"rill")

    def log_message(self, *args):
        pass


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        if self.server.delay:
            time.sleep(self.server.delay)
        query, sock = self.request
        pos = query.index(b"\0", 12) + 5
        question = query[12:pos]
        answer = b""
        if question[-4:] == bytes.fromhex("00010001"):
            answer = bytes.fromhex("c00c000100010000003c00047f000001")
        header = query[:2] + bytes.fromhex("81800001") + bytes([0, int(bool(answer))]) + bytes(4)
        sock.sendto(header + question + answer, self.client_address)


def vacant_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(port, path, payload=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        if payload is None:
            conn.request("GET", path)
        else:
            conn.request("PUT", path, json.dumps(payload), {"Content-Type": "application/json"})
        response = conn.getresponse()
        content = response.read()
        if response.status not in (200, 204):
            raise RuntimeError((path, response.status, content[:300]))
        return content
    finally:
        conn.close()


def run(binary, dns, origin, reference, rounds):
    api = vacant_port()
    mixed = vacant_port()
    while mixed == api:
        mixed = vacant_port()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "config.yaml")
        cfg = f"""external-controller: 127.0.0.1:{api}
mixed-port: {mixed}
allow-lan: false
mode: rule
log-level: warning
ipv6: false
unified-delay: true
dns:
  enable: true
  enhanced-mode: redir-host
  nameserver: [127.0.0.1:{dns}]
proxies:
  - {{name: slow, type: http, server: 127.0.0.1, port: {origin}}}
proxy-groups:
  - name: sample
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - DOMAIN,probe.test,sample
  - MATCH,REJECT
"""
        path.write_text(cfg, encoding="utf-8")
        cmd = [str(binary.resolve()), "-d", tmp, "-f", str(path)]
        env = dict(os.environ, XDG_CONFIG_HOME=tmp)
        flags = ["-t"] if reference else ["-t", "--offline", "--compat-report"]
        result = subprocess.run(cmd + flags, env=env, check=True, timeout=20, stdout=subprocess.PIPE)
        if not reference:
            report = json.loads(result.stdout)
            assert report["valid"] and report["effective"]["unified_delay"], report
            assert report["issues"] == [], report
        proc = subprocess.Popen(cmd, env=env)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(f"early exit {proc.returncode}")
                try:
                    request(api, "/version")
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("controller did not become ready")
            for n in range(rounds):
                # A rule change and reversal exercise the live route table.
                path.write_text(cfg.replace("MATCH,REJECT", "MATCH,DIRECT"), encoding="utf-8")
                request(api, "/configs", {"path": str(path)})
                assert json.loads(request(api, "/rules"))["rules"][-1]["proxy"] == "DIRECT"
                path.write_text(cfg, encoding="utf-8")
                request(api, "/configs", {"path": str(path)})
                assert request(mixed, f"http://probe.test:{origin}/{n}") == b"rill"
            members = json.loads(request(api, "/proxies"))["proxies"]["sample"]["all"]
            rules = [r["proxy"] for r in json.loads(request(api, "/rules"))["rules"]]
            assert members == ["DIRECT", "REJECT"] and rules == ["sample", "REJECT"]
            if not reference:
                probe = "/proxies/slow/delay?url=http%3A%2F%2Fprobe.test%2F&timeout=3500"
                start = time.monotonic()
                exchange = json.loads(request(api, probe))["delay"]
                assert (time.monotonic() - start) * 1000 - exchange >= 200, exchange
                path.write_text(cfg.replace("unified-delay: true", "unified-delay: false"),
                                encoding="utf-8")
                request(api, "/configs", {"path": str(path)})
                total = json.loads(request(api, probe))["delay"]
                assert total >= 240, total
                metrics = request(api, "/metrics").decode()
                for name in ["dns_exchange", "routing", "dial", "first_download"]:
                    key = f'rill_stage_seconds_count{{stage="{name}"}} '
                    assert int(metrics.split(key, 1)[1].splitlines()[0]) > 0, name
            print(binary.name, rounds, "rounds passed", flush=True)
            return members, rules
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rill", type=Path)
    parser.add_argument("--mihomo", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--dns-delay-ms", type=int, default=0)
    parser.add_argument("--response-delay-ms", type=int, default=0)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    if min(args.dns_delay_ms, args.response_delay_ms) < 0:
        parser.error("delays must be nonnegative")
    with contextlib.ExitStack() as stack:
        dns = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), Resolver))
        origin = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Origin))
        dns.delay = args.dns_delay_ms / 1000
        origin.delay = args.response_delay_ms / 1000
        for server in [dns, origin]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        ports = dns.server_address[1], origin.server_address[1]
        actual = run(args.rill, *ports, False, args.rounds)
        if args.mihomo:
            expected = run(args.mihomo, *ports, True, args.rounds)
            assert actual == expected


if __name__ == "__main__":
    main()
