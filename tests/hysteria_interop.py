"""Exercise Hysteria v1, including XPlus and UDP fragmentation, with sing-box."""
import argparse
import base64
import json
from pathlib import Path
import socket
import tempfile

from named_inbound_interop import IP, connect, denied, identity, port, run, target, tcp_echo, udp_echo


def exercise(args, root, tcp, udp):
    identity(root)
    remote = tcp.getsockname()[1]
    for obfs in ('', 'loopback-xplus'):
        ready, listen = port(), port()
        server = root / 'server.json'
        server.write_text(json.dumps({
            'inbounds': [
                dict(type='mixed', listen=IP, listen_port=ready),
                dict(type='hysteria', listen=IP, listen_port=listen, up_mbps=100,
                     down_mbps=100, obfs=obfs, users=[dict(auth_str='localonly')],
                     tls=dict(enabled=True, certificate_path=str(root / 'cert'),
                              key_path=str(root / 'key'), alpn=['hysteria']))]}))
        with run([args.sing_box, 'run', '-c', server], ready):
            for wrong in (False, True):
                password = 'incorrect' if wrong else 'localonly'
                auth = ({'auth-str': password} if not obfs else
                        {'auth': base64.b64encode(password.encode()).decode()})
                mixed = port()
                client = root / 'client.yaml'
                client.write_text(json.dumps({
                    'mixed-port': mixed,
                    'proxies': [dict(name='hop', type='hysteria', server=IP, port=listen,
                                     sni='localhost', udp=True, up=100, down='100 Mbps',
                                     obfs=obfs, **auth, **{'skip-cert-verify': True})],
                    'rules': ['MATCH,hop']}))
                with run([args.rill, '-f', client], mixed):
                    sock, _ = connect(mixed, 1, remote)
                    if wrong:
                        denied(sock, tcp)
                        continue
                    tcp_echo(sock, tcp)
                    ctrl, relay = connect(mixed, 3, 0)
                    with ctrl:
                        udp_echo(udp, relay, b'\0\0\0' + target(remote))
                    tcp_echo(connect(mixed, 1, remote)[0], tcp)
        print('PASS Hysteria v1 TCP, UDP, wrong credentials', obfs or 'plain')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sing-box', default='sing-box')
    parser.add_argument('--rill', default='target/release/rill')
    socket.setdefaulttimeout(5)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        exercise(parser.parse_args(), Path(tmp), tcp, udp)
