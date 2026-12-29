"""Run native QUIC clients and listeners against mihomo on loopback."""
import argparse
import json
from pathlib import Path
import select
import socket
import tempfile

from named_inbound_interop import (IP, UUID, concurrent_echo, connect, denied, identity,
                                   port, run, target, tcp_echo, udp_echo)


def check(args, root, tls, tcp, udp, reverse, case):
    outbound, inbound = (args.rill, args.mihomo) if reverse else (args.mihomo, args.rill)
    listen, ready = port(), port()
    kind = 'tuic' if case.startswith('v') else 'hysteria2'
    auth = {'token': ['localtoken'], 'users': {UUID: 'localonly'}} if kind == 'tuic' else {
        'users': {'alice': 'localonly'}}
    obfs = {'obfs': 'salamander', 'obfs-password': 'localobfs'} if case == 'salamander' else {}
    if case.startswith('shadowquic'):
        kind = 'shadowquic'
        auth = {'users': [{'username': 'alice', 'password': 'localonly'}],
                'jls-upstream': {'addr': f'{IP}:{port()}', 'sni': 'localhost'}}
        tls = {}
    server = root / 'server.yaml'
    rules = ['MATCH,DIRECT']
    if not reverse and not case.startswith('v4'):
        rules = ['IN-USER,' + (UUID if kind == 'tuic' else 'alice') + ',DIRECT', 'MATCH,REJECT']
    server.write_text(json.dumps({
        'listeners': [dict(name='test', type=kind, listen=IP, port=listen,
                           alpn=['h3'], **auth, **tls, **obfs)],
        'mixed-port': ready, 'rules': rules, 'log-level': 'debug'}))

    def command(binary, config):
        return [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]

    remote = tcp.getsockname()[1]
    with run(command(inbound, server), ready):
        for wrong in (False, True):
            mixed = port()
            client = root / 'client.yaml'
            fields = {'password': 'bad' if wrong else 'localonly'}
            if kind == 'tuic':
                if case.startswith('v4'):
                    fields = {'token': 'bad' if wrong else 'localtoken'}
                else:
                    fields['uuid'] = UUID
                fields['udp-relay-mode'] = 'quic' if case.endswith('stream') else 'native'
            if kind == 'shadowquic':
                fields.update(username='alice', **{'udp-over-stream': case.endswith('stream')})
            else:
                fields['skip-cert-verify'] = True
            client.write_text(json.dumps({
                'mixed-port': mixed, 'log-level': 'debug',
                'proxies': [dict(name='hop', type=kind, server=IP, port=listen,
                                 sni='localhost', alpn=['h3'], udp=True,
                                 **fields, **obfs)],
                'rules': ['MATCH,hop']}))
            with run(command(outbound, client), mixed):
                sock, _ = connect(mixed, 1, remote)
                if wrong:
                    if kind == 'shadowquic':
                        with sock:
                            sock.sendall(b'denied')
                            assert not select.select([tcp], [], [], 2)[0]
                    else:
                        denied(sock, tcp)
                    continue
                tcp_echo(sock, tcp)
                tcp_echo(connect(mixed, 1, remote)[0], tcp)
                if not reverse and case in ('v5', 'hysteria2'):
                    concurrent_echo(mixed, tcp)
                ctrl, relay = connect(mixed, 3, 0)
                with ctrl:
                    sizes = (13, 900, 8) if case in ('v4', 'shadowquic') else (13, 1400, 8)
                    udp_echo(udp, relay, b'\0\0\0' + target(remote), sizes)
    print(f'PASS {case} {outbound} -> {inbound} TCP/UDP and wrong credentials')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rill', default='target/release/rill')
    parser.add_argument('--case', nargs='*', default=['v4', 'v5', 'v4-stream', 'v5-stream',
                                                     'hysteria2', 'salamander'])
    parser.add_argument('--direction', choices=['in', 'out', 'both'], default='both')
    args = parser.parse_args()
    socket.setdefaulttimeout(5)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        root = Path(tmp)
        tls = identity(root)
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        for case in args.case:
            for reverse in (False, True):
                if args.direction in ('both', 'out' if reverse else 'in'):
                    print('Testing', case, 'out' if reverse else 'in')
                    check(args, root, tls, tcp, udp, reverse, case)
