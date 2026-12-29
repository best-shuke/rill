"""Check conventional listeners, proxy adapters and route actions on loopback."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile
from named_inbound_interop import (IP, connect, denied, mihomo_client, port,
                                   read, run, target, tcp_echo, udp_echo)


def exercise(args, root, tcp, udp):
    remote = tcp.getsockname()[1]
    for client, server in ((args.rill, args.mihomo), (args.mihomo, args.rill)):
        for inbound, outbound in (('http', 'http'), ('socks', 'socks5'),
                                   ('mixed', 'http'), ('mixed', 'socks5'),
                                   ('shadowsocks', 'ss')):
            listen = port()
            common = dict(cipher='aes-128-gcm', password='localonly') if outbound == 'ss' else {}
            listener = dict(name='local', type=inbound, listen=IP, port=listen, **common)
            if outbound != 'http':
                listener['udp'] = True
            config = root / 'server.yaml'
            config.write_text(json.dumps({
                'listeners': [listener], 'log-level': 'warning',
                'proxies': [dict(name='bypass', type='direct')],
                'rules': ['MATCH,bypass'],
            }))
            cmd = [server, *(['-d', root] if server == args.mihomo else []), '-f', config]
            with run(cmd, listen):
                proxy = dict(name='peer', type=outbound, server=IP, port=listen,
                             udp=outbound != 'http', **common)
                if client == args.mihomo:
                    context = mihomo_client(client, root, proxy)
                else:
                    mixed = port()
                    config = root / 'client.yaml'
                    config.write_text(json.dumps({
                        'mixed-port': mixed, 'log-level': 'warning',
                        'proxies': [proxy], 'rules': ['MATCH,peer']
                    }))
                    context = run([client, '-f', config], mixed)
                with context as ready:
                    if ready is not None:
                        mixed = ready
                    tcp_echo(connect(mixed, 1, remote)[0], tcp)
                    if outbound != 'http':
                        ctrl, relay = connect(mixed, 3, 0)
                        with ctrl:
                            udp_echo(udp, relay, b'\0\0\0' + target(remote))
                print('PASS', client, outbound, '->', server, inbound)


def gost_relay(args, root, tcp, udp):
    remote = tcp.getsockname()[1]
    for transport in ('tcp', 'mwss'):
        listen = port()
        url = f'relay+{transport}://alice:localonly@{IP}:{listen}'
        with run([args.gost, '-L', url], listen):
            proxy = dict(name='peer', type='gost-relay', server=IP, port=listen,
                         username='alice', password='localonly', udp=True)
            if transport == 'mwss':
                proxy.update(ws=True, mux=True, tls=True, sni='localhost',
                             **{'skip-cert-verify': True, 'ws-opts': {'path': '/ws'}})
            for binary in (args.rill, args.mihomo):
                mixed = port()
                config = root / 'gost.yaml'
                config.write_text(json.dumps({
                    'mixed-port': mixed, 'log-level': 'warning',
                    'proxies': [proxy], 'rules': ['MATCH,peer']
                }))
                cmd = [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]
                with run(cmd, mixed):
                    tcp_echo(connect(mixed, 1, remote)[0], tcp)
                    ctrl, relay = connect(mixed, 3, 0)
                    with ctrl:
                        udp_echo(udp, relay, b'\0\0\0' + target(remote))
                print('PASS', binary, 'gost-relay', transport, 'TCP/UDP')


def transparent_config(args, root):
    # Do not change host routing. Data path tests use privileged Linux guests.
    config = root / 'transparent.yaml'
    config.write_text(json.dumps({
        'listeners': [
            dict(name='redirect', type='redir', listen=IP, port=port()),
            dict(name='transparent', type='tproxy', listen=IP, port=port(), firewall=False),
            dict(name='device', type='tun', **{'auto-route': False, 'inet4-address': ['10.8.0.1/30']}),
        ],
        'rules': ['IN-NAME,redirect,DIRECT', 'IN-NAME,transparent,DIRECT',
                  'IN-NAME,device,DIRECT', 'MATCH,REJECT'],
    }))
    subprocess.run([args.rill, '-t', '--offline', '-f', config], check=True)
    print('PASS named redir, tproxy and tun configuration only')


def actions(args, root, tcp):
    question = bytes.fromhex('f111 0100 0001 0000 0000 0000') + b'\x04echo\x04test\x00\x00\x01\x00\x01'

    def check(answer):
        assert answer[:2] == question[:2] and answer[2] & 128 and not (answer[3] & 15), answer
        assert answer[6:8] == b'\0\1' and socket.inet_aton('192.0.2.41') in answer[12:], answer

    for binary in (args.rill, args.mihomo):
        mixed = port()
        config = root / 'actions.yaml'
        config.write_text(json.dumps({
            'mixed-port': mixed, 'log-level': 'warning',
            'proxies': [dict(name='block', type='reject'), dict(name='resolve', type='dns')],
            'dns': {'enable': True, 'nameserver': ['127.0.0.1:1'], 'use-hosts': True},
            'hosts': {'echo.test': '192.0.2.41'},
            'rules': ['DST-PORT,53,resolve', 'MATCH,block']
        }))
        cmd = [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]
        with run(cmd, mixed):
            sock, _ = connect(mixed, 1, 53)
            with sock:
                sock.sendall(len(question).to_bytes(2, 'big') + question)
                check(read(sock, int.from_bytes(read(sock, 2), 'big')))
            ctrl, relay = connect(mixed, 3, 0)
            with ctrl, socket.socket(type=socket.SOCK_DGRAM) as udp:
                header = b'\0\0\0' + target(53)
                udp.sendto(header + question, (IP, relay))
                data = udp.recv(4096)
                assert data.startswith(header)
                check(data[len(header):])
            print('PASS', binary, 'DNS over TCP/UDP')
            denied(connect(mixed, 1, tcp.getsockname()[1])[0], tcp)
            print('PASS', binary, 'reject')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gost', default='gost')
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rill', default='target/release/rill')
    args = parser.parse_args()
    socket.setdefaulttimeout(4)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        exercise(args, Path(tmp), tcp, udp)
        actions(args, Path(tmp), tcp)
        gost_relay(args, Path(tmp), tcp, udp)
        transparent_config(args, Path(tmp))
