"""Exercise a userspace WireGuard client with sing-box as the loopback peer."""
import argparse
import base64
import json
import os
from pathlib import Path
import socket
import tempfile
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from named_inbound_interop import IP, connect, port, run, target, tcp_echo


def enc(raw):
    return base64.b64encode(raw).decode()


def keys():
    key = X25519PrivateKey.generate()
    return enc(key.private_bytes_raw()), enc(key.public_key().public_bytes_raw())


def test(args, root, tcp, udp, peers):
    ready, mixed = port(), port()
    client, pub_client = keys()
    endpoints, routes, members = [], [], []
    for i in range(2 if peers == 'overlap' else 1):
        server, pub_server = keys()
        psk = enc(os.urandom(32))
        tag = f'wg{i}'
        listen = port()
        endpoints.append(dict(type='wireguard', tag=tag, system=False, listen_port=listen,
                              address=[f'10.9.{i}.1/24'], private_key=server, mtu=1450,
                              peers=[dict(public_key=pub_client, pre_shared_key=psk,
                                          allowed_ips=['10.9.0.2/32'])]))
        # A reply is possible only when the client chose the right peer.
        routes.append(dict(inbound=tag, ip_cidr=[f'192.0.2.{i+1}/32'], action='route',
                           outbound='local', override_address=IP))
        members.append(dict(server=IP, port=listen, **{
            'public-key': pub_server, 'pre-shared-key': psk,
            'allowed-ips': ['192.0.2.2/32' if i else '192.0.2.0/24']}))
    routes.append(dict(action='reject'))
    server_config = root / 'server.json'
    server_config.write_text(json.dumps({
        'inbounds': [dict(type='mixed', listen=IP, listen_port=ready)],
        'endpoints': endpoints,
        'outbounds': [dict(type='direct', tag='local')],
        'route': {'rules': routes}}))
    config = root / 'client.yaml'
    proxy = dict(type='wireguard', name='hop', ip='10.9.0.2/32', udp=True, mtu=1450,
                 **{'private-key': client, 'persistent-keepalive': 15},
                 **({'peers': members} if peers != 'inline' else members[0]))
    config.write_text(json.dumps({'mixed-port': mixed, 'proxies': [proxy], 'rules': ['MATCH,hop']}))
    with run([args.sing_box, 'run', '-c', server_config], ready), run([args.rill, '-f', config], mixed):
        remote = tcp.getsockname()[1]
        tcp_echo(connect(mixed, 1, remote, '192.0.2.1')[0], tcp)
        ctrl, relay = connect(mixed, 3, 0)
        with ctrl, socket.socket(type=socket.SOCK_DGRAM) as sock:
            for i in range(len(members)):
                host = f'192.0.2.{i+1}'
                tcp_echo(connect(mixed, 1, remote, host)[0], tcp)
                header = b'\0\0\0' + target(remote, host)
                for size in (13, 1400, 8):
                    payload = os.urandom(size)
                    sock.sendto(header + payload, (IP, relay))
                    data, endpoint = udp.recvfrom(65535)
                    assert data == payload
                    udp.sendto(data[::-1], endpoint)
                    assert sock.recv(65535) == header + payload[::-1]
        tcp_echo(connect(mixed, 1, remote, '192.0.2.1')[0], tcp)
        print('PASS WireGuard PSK TCP and UDP', peers)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sing-box', default='sing-box')
    parser.add_argument('--rill', default='target/release/rill')
    args = parser.parse_args()
    socket.setdefaulttimeout(5)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        for peers in ('inline', 'single', 'overlap'):
            test(args, Path(tmp), tcp, udp, peers)
