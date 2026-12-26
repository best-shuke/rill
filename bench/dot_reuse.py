"""Measure direct DoT reuse for unique A queries against a local TLS server."""
import argparse
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import statistics
import subprocess
import tempfile
import threading
import time


class Dot(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with self.server.context.wrap_socket(self.request, server_side=True) as stream:
            self.server.handshakes += 1
            with stream.makefile("rb") as reader:
                while size := reader.read(2):
                    query = reader.read(int.from_bytes(size, "big"))
                    question = query[12:query.index(b"\0", 12) + 5]
                    header = query[:2] + bytes.fromhex("81800001000100000000")
                    answer = bytes.fromhex("c00c000100010000003c0004c0000201")
                    reply = header + question + answer
                    stream.sendall(len(reply).to_bytes(2, "big") + reply)


def measure(binary, server, count):
    with tempfile.TemporaryDirectory() as home:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = Path(home, "config.yaml")
        config.write_text(f"""external-controller: 127.0.0.1:{port}
ipv6: false
log-level: error
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver: ['tls://127.0.0.1:{server.server_address[1]}#sni=localhost&skip-cert-verify=true']
rules: ['MATCH,DIRECT']
""")
        cmd = [str(binary.resolve()), "-f", str(config), "-d", home]
        env = dict(os.environ, XDG_CONFIG_HOME=home)
        with subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL) as proc:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError(f"startup failed: {proc.returncode}")
                    try:
                        conn.connect()
                        break
                    except OSError:
                        time.sleep(0.05)
                times = []
                initial = server.handshakes
                for i in range(count):
                    start = time.monotonic_ns()
                    conn.request("GET", f"/dns/query?name=probe{i}.test&type=A")
                    reply = conn.getresponse().read()
                    times.append((time.monotonic_ns() - start) / 1e6)
                    if b'"192.0.2.1"' not in reply:
                        raise RuntimeError(reply[:250])
                return dict(binary=binary.name, queries=count,
                            handshakes=server.handshakes - initial,
                            p50_ms=round(statistics.median(times), 3),
                            p95_ms=round(sorted(times)[(95 * count - 1) // 100], 3))
            finally:
                conn.close()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="+")
    parser.add_argument("--queries", type=int, default=100)
    opts = parser.parse_args()
    if opts.queries < 1:
        parser.error("queries must be positive")
    with tempfile.TemporaryDirectory() as tmp, socketserver.ThreadingTCPServer(
        ("127.0.0.1", 0), Dot
    ) as server:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", "key", "-out", "cert", "-days", "1", "-subj",
                        "/CN=localhost"], cwd=tmp, check=True, stderr=subprocess.PIPE)
        server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.context.load_cert_chain(Path(tmp, "cert"), Path(tmp, "key"))
        server.context.set_alpn_protocols(["dot"])
        server.handshakes = 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for exe in opts.binary:
                print(json.dumps(measure(exe, server, opts.queries)), flush=True)
        finally:
            server.shutdown()
