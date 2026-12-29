"""Check Mieru and Sudoku over TCP with both client/server assignments."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import select
import socket
import tempfile

from named_inbound_interop import (IP, concurrent_echo, connect, mihomo_client, port, read,
                                   run, target, tcp_echo, udp_echo)


def check(args, root, tcp, udp, reverse, case):
    outbound, inbound = (args.rill, args.mihomo) if reverse else (args.mihomo, args.rill)
    listen, ready = port(), port()
    server = root / 'server.yaml'
    kind = 'mieru' if case == 'mieru' else 'sudoku'
    rule = 'IN-USER,alice,DIRECT' if case == 'mieru' else 'IN-TYPE,SUDOKU,DIRECT'
    rules = ['MATCH,DIRECT'] if reverse else [rule, 'MATCH,REJECT']
    if kind == 'mieru':
        inbound_opts = {'transport': 'TCP', 'users': {'alice': 'localonly'},
                        'user-hint-is-mandatory': True}
        client_opts = {'transport': 'TCP', 'username': 'alice', 'multiplexing': 'MULTIPLEXING_OFF'}
    else:
        common = {'enable-pure-downlink': True,
                  'table-type': 'prefer_ascii' if case.endswith('ascii') else 'prefer_entropy',
                  'aead-method': 'aes-128-gcm' if case.endswith('ascii') else 'chacha20-poly1305'}
        inbound_opts = {'key': 'localonly', 'disable-http-mask': case != 'legacy', **common}
        client_opts = {'http-mask': case == 'legacy', **common}
    server.write_text(json.dumps({
        'listeners': [dict(name='test', type=kind, listen=IP, port=listen, **inbound_opts)],
        'mixed-port': ready, 'rules': rules, 'log-level': 'debug'}))

    def command(binary, config):
        return [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]

    remote = tcp.getsockname()[1]
    with run(command(inbound, server), ready):
        for wrong in (False, True):
            client_opts['password' if kind == 'mieru' else 'key'] = 'bad' if wrong else 'localonly'
            proxy = dict(name='peer', type=kind, server=IP, port=listen, udp=True, **client_opts)
            with ExitStack() as processes:
                if outbound == args.mihomo:
                    mixed = processes.enter_context(mihomo_client(outbound, root, proxy))
                else:
                    mixed = port()
                    client = root / 'client.yaml'
                    client.write_text(json.dumps({
                        'mixed-port': mixed, 'log-level': 'debug',
                        'proxies': [proxy], 'rules': ['MATCH,peer']}))
                    processes.enter_context(run(command(outbound, client), mixed))
                sock, _ = connect(mixed, 1, remote)
                if wrong:
                    with sock:
                        sock.sendall(b'denied')
                        assert not select.select([tcp], [], [], 2)[0]
                    continue
                with sock:
                    payload = bytes(range(256)) * 400
                    sock.sendall(payload)
                    peer, _ = tcp.accept()
                    with peer:
                        assert read(peer, len(payload)) == payload
                        peer.sendall(payload)
                        assert read(sock, len(payload)) == payload
                tcp_echo(connect(mixed, 1, remote)[0], tcp)
                if kind == 'mieru':
                    concurrent_echo(mixed, tcp)
                ctrl, relay = connect(mixed, 3, 0)
                with ctrl:
                    udp_echo(udp, relay, b'\0\0\0' + target(remote))
    print(f'PASS {case} {outbound} -> {inbound} TCP/UDP and wrong credentials')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rill', default='target/release/rill')
    parser.add_argument('--direction', choices=['in', 'out', 'both'], default='both')
    parser.add_argument('--case', nargs='+', default=['mieru', 'sudoku', 'sudoku-ascii', 'legacy'])
    args = parser.parse_args()
    socket.setdefaulttimeout(5)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        for reverse in (False, True):
            if args.direction in ('both', 'out' if reverse else 'in'):
                for case in args.case:
                    check(args, Path(tmp), tcp, udp, reverse, case)
