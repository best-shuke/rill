"""Run with the independent peer built from rill-proxy/tests/support/zerotier-server."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile
from threading import Thread

from masque_interop import echo
from named_inbound_interop import IP, connect, port, read, run, target


def serve(proc, local, remote):
    for line in proc.stdout:
        reply = echo(bytes.fromhex(line), local, remote)
        print(reply.hex() if reply else '', file=proc.stdin, flush=True)


def exercise(binary, root, proc, network):
    key, local, remote = proc.stdout.readline().split()
    Thread(target=serve, args=(proc, local, remote), daemon=True).start()
    mixed = port()
    config = root / 'client.yaml'
    proxy = dict(name='hop', type='zerotier', network=network,
                 planet='planet', udp=True, **{'identity-secret': key})
    config.write_text(json.dumps({'mixed-port': mixed, 'proxies': [proxy], 'rules': ['MATCH,hop']}))
    with run([binary, '-d', root, '-f', config], mixed):
        client, _ = connect(mixed, 1, 8080, remote)
        with client:
            client.sendall(b'hello')
            assert read(client, 5) == b'olleh'
        ctrl, relay = connect(mixed, 3, 0)
        with ctrl, socket.socket(type=socket.SOCK_DGRAM) as sock:
            header = b'\0\0\0' + target(8080, remote)
            for data in (b'hello', bytes(range(251))*4):
                sock.sendto(header + data, (IP, relay))
                assert sock.recv(65535) == header + data[::-1]
        print('PASS ZeroTier ad hoc private planet, TCP and UDP', network)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rill', default='target/debug/rill')
    parser.add_argument('--peer', default='zerotier-server')
    args = parser.parse_args()
    socket.setdefaulttimeout(25)
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        for network in ('ff0a000000000001', 'ff0000ffff000000'):
            with subprocess.Popen([args.peer, home / 'planet', network], text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
                try:
                    exercise(args.rill, home, peer, network)
                finally:
                    peer.kill()
