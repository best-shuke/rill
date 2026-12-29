"""Exercise named rill listeners using a real mihomo SOCKS client on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time

IP = '127.0.0.1'
UUID = '9b2e0d8a-0000-4000-8000-00000000b1e5'


def port():
    # A mihomo mixed listener binds both protocols on the same port.
    for _ in range(64):
        with socket.socket() as sock, socket.socket(type=socket.SOCK_DGRAM) as udp:
            sock.bind((IP, 0))
            try:
                udp.bind(sock.getsockname())
            except OSError:
                continue
            return sock.getsockname()[1]
    raise RuntimeError('no free TCP and UDP port pair')


@contextmanager
def run(args, ready):
    with run_process(args, ready):
        yield


@contextmanager
def run_process(args, ready, *, env=None):
    proc = subprocess.Popen(args, env=env)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(f'{args[0]} exited during startup')
            try:
                with socket.create_connection((IP, ready), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError(f'{args[0]} did not start')
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def read(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError('short reply')
        data.extend(chunk)
    return data


def target(remote, host=IP):
    if ':' in host:
        return b'\x04' + socket.inet_pton(socket.AF_INET6, host) + struct.pack('!H', remote)
    return b'\x01' + socket.inet_aton(host) + struct.pack('!H', remote)


def connect(proxy, command, remote, host=IP):
    sock = socket.create_connection((IP, proxy))
    sock.sendall(b'\x05\x01\x00')
    assert read(sock, 2) == b'\x05\x00'
    sock.sendall(bytes([5, command, 0]) + target(remote, host))
    head = read(sock, 4)
    assert head[:3] == b'\x05\x00\x00', head
    read(sock, {1: 4, 4: 16}[head[3]])
    return sock, int.from_bytes(read(sock, 2), 'big')


def denied(client, tcp):
    with client:
        try:
            client.sendall(b'denied')
            assert not client.recv(1)
        except (ConnectionResetError, BrokenPipeError):
            pass
    assert not select.select([tcp], [], [], 0)[0], 'unauthenticated connection reached echo server'


def concurrent_echo(mixed, tcp):
    """Check independent sessions on the same account across record boundaries."""
    remote = tcp.getsockname()[1]
    size = 2 * 32768 + 1

    def client():
        payload = os.urandom(size)
        with connect(mixed, 1, remote)[0] as conn:
            conn.sendall(payload[:7])
            conn.sendall(payload[7:])
            if read(conn, size) != payload[::-1]:
                raise ValueError('session returned unexpected data')
            conn.sendall(b'!')
            if read(conn, 1) != b'?':
                raise ValueError('missing session acknowledgement')

    # Keep peers open until the clients verify their final reply. Closing
    # either side early can cause the other kernel to tear down both halves.
    with ExitStack() as peers, ThreadPoolExecutor(max_workers=8) as pool:
        clients = [pool.submit(client) for _ in range(8)]
        for _ in clients:
            peer = peers.enter_context(tcp.accept()[0])
            peer.sendall(read(peer, size)[::-1])
            if read(peer, 1) != b'!':
                raise ValueError('missing session acknowledgement')
            peer.sendall(b'?')
        for result in clients:
            result.result()


def tcp_echo(client, tcp):
    with client:
        client.sendall(b'hello')
        peer, _ = tcp.accept()
        with peer:
            assert read(peer, 5) == b'hello'
            peer.sendall(b'world')
            assert read(client, 5) == b'world'


@contextmanager
def mihomo_client(binary, root, proxy):
    # ApplyConfig opens the mixed port before tunnel.OnRunning(). A TCP
    # connect alone can race the last part of startup. Probe an isolated
    # DIRECT destination, never retry a request through the tested proxy.
    with socket.socket() as probe:
        probe.bind((IP, 0))
        probe.listen()
        probe.settimeout(.2)
        direct = probe.getsockname()[1]
        mixed = port()
        client = root / 'client.yaml'
        client.write_text(json.dumps({
            'mixed-port': mixed, 'proxies': [proxy],
            'rules': [f'DST-PORT,{direct},DIRECT', 'MATCH,peer'], 'log-level': 'error'
        }))
        with run([binary, '-d', root, '-f', client], mixed):
            for _ in range(20):
                try:
                    tcp_echo(connect(mixed, 1, direct)[0], probe)
                    break
                except (TimeoutError, ConnectionError, EOFError):
                    continue
            else:
                raise TimeoutError('mihomo did not route the readiness probe')
            yield mixed


def udp_echo(udp, relay, header, sizes=(13, 1400, 8)):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        for size in sizes:
            payload = bytes(i % 251 for i in range(size))
            sock.sendto(header + payload, (IP, relay))
            data, peer = udp.recvfrom(65535)
            assert data == payload
            udp.sendto(payload[::-1], peer)
            assert sock.recv(65535) == header + payload[::-1]


def check_udp_isolation(mixed, udp, remote):
    # Two live associations, one destination. Send replies in reverse
    # order to rule out dispatch by the destination or a single FIFO.
    header = b'\0\0\0' + target(remote)
    first, relay_a = connect(mixed, 3, 0)
    with first, socket.socket(type=socket.SOCK_DGRAM) as a:
        second, relay_b = connect(mixed, 3, 0)
        with second, socket.socket(type=socket.SOCK_DGRAM) as b:
            a.sendto(header + b'one', (IP, relay_a))
            one, src_a = udp.recvfrom(65535)
            b.sendto(header + b'two', (IP, relay_b))
            two, src_b = udp.recvfrom(65535)
            assert (one, two) == (b'one', b'two')
            udp.sendto(b'B', src_b)
            udp.sendto(b'A', src_a)
            assert b.recv(65535) == header + b'B'
            assert a.recv(65535) == header + b'A'


def identity(root):
    key, cert = root / 'key', root / 'cert'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec',
                    '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=localhost',
                    '-addext', 'subjectAltName=DNS:localhost'],
                   check=True)
    return {'certificate': cert.read_text(), 'private-key': key.read_text()}


def exercise(args, root, tcp, udp):
    tls = identity(root)
    remote = tcp.getsockname()[1]
    tunnel, plain, secure, trojan = port(), port(), port(), port()
    anytls, trust = port(), port()
    vmess, vmess_tls = port(), port()
    snell = {port(): v for v in (3, 4, 5, 6)}
    unshaped = port()
    snell[unshaped] = 6
    listeners = [
        dict(name='trust', type='trusttunnel', users=[dict(username='alice', password='localonly')],
             network=['tcp'], port=trust, **tls),
        dict(name="any", type="anytls", users={"alice": "localonly"}, port=anytls, **tls),
        dict(name='fixed', type='tunnel', network=['tcp', 'udp'],
             target=f'{IP}:{remote}', port=tunnel),
        dict(name='vm', type='vmess', users=[dict(uuid=UUID, alterId=0, username='alice')], port=vmess),
        dict(name='vm-tls', type='vmess', users=[dict(username="alice", uuid=UUID)], port=vmess_tls, **tls),
        dict(name='plain', type='vless', users=[dict(username="alice", uuid=UUID)], port=plain),
        dict(name='secure', type='vless', users=[dict(username="alice", uuid=UUID)], port=secure, **tls),
        dict(name='pass', type='trojan', users=[dict(username='alice', password='localonly')], port=trojan, **tls),
    ]
    for listen, version in snell.items():
        extra = {'mode': 'unshaped'} if listen == unshaped else {}
        listeners.append(dict(name=f'snell-{listen}', type='snell', port=listen,
                              psk='snell-localonly', version=version, udp=True, **extra))
    for entry in listeners:
        entry['listen'] = IP
    cfg = root / 'rill.yaml'
    # Exercise the real route metadata as well as the wire handshake.
    rules = ['IN-NAME,fixed,DIRECT', 'IN-TYPE,SNELL,DIRECT', 'IN-USER,alice,DIRECT', 'MATCH,REJECT']
    cfg.write_text(json.dumps({'listeners': listeners, 'rules': rules,
                               'log-level': 'warning'}))
    reverse = []
    with run([args.rill, '-f', cfg], trojan):
        tcp_echo(socket.create_connection((IP, tunnel)), tcp)
        udp_echo(udp, tunnel, b'')
        print('PASS tunnel TCP/UDP')
        cases = [('vless', plain), ('vless', secure), ('trojan', trojan), ('anytls', anytls)]
        cases.extend([('vmess', vmess), ('vmess', vmess_tls), ('trusttunnel', trust)])
        for kind, listen in cases + [('snell', p) for p in snell]:
            for wrong in (False, True):
                proxy = dict(type=kind, name='peer', server=IP, port=listen, udp=True)
                if kind == 'snell':
                    proxy.update(version=snell[listen], psk='invalid-localonly' if wrong else 'snell-localonly')
                    if listen == unshaped:
                        proxy['mode'] = 'unshaped'
                elif kind == 'vmess':
                    proxy.update(uuid=UUID[:-1] + '7' if wrong else UUID, alterId=0,
                                 cipher='auto', tls=listen == vmess_tls)
                    if listen == vmess_tls:
                        proxy.update(cipher='chacha20-poly1305', xudp=True, **{'global-padding': True})
                elif kind == 'vless':
                    proxy.update(uuid=UUID[:-1] + '7' if wrong else UUID, tls=listen == secure)
                else:
                    proxy.update(password='bad' if wrong else 'localonly')
                if kind == 'trusttunnel':
                    proxy.update(username='alice', **{'health-check': True})
                if listen not in (plain, vmess) and kind != 'snell':
                    proxy.update({'skip-cert-verify': True, 'sni': 'localhost'})
                if not wrong:
                    reverse.append(proxy.copy())
                with mihomo_client(args.mihomo, root, proxy) as mixed:
                    sock, _ = connect(mixed, 1, remote)
                    if wrong:
                        denied(sock, tcp)
                        continue
                    tcp_echo(sock, tcp)
                    ctrl, relay = connect(mixed, 3, 0)
                    with ctrl:
                        udp_echo(udp, relay, b'\0\0\0' + target(remote))
            label = f'v{snell[listen]}' if kind == 'snell' else f'tls={listen not in (plain, vmess)}'
            if listen == unshaped:
                label += ' unshaped'
            print(f'PASS {kind} {label} TCP/UDP and invalid credential')

    # Only permit cleartext VLESS for this loopback fixture.
    next(v for v in listeners if v['name'] == 'plain')['allow-insecure'] = True
    # Repeat successful TCP and UDP exchanges with the client/server
    # roles reversed. Keep the same credentials, TLS material and ports.
    cfg.write_text(json.dumps({'listeners': [v for v in listeners if v['type'] != 'tunnel'],
                               'rules': ['MATCH,DIRECT'], 'log-level': 'error'}))
    with run([args.mihomo, '-d', root, '-f', cfg], trojan):
        for proxy in reverse:
            if proxy['type'] == 'trusttunnel':
                proxy.pop('health-check')
                proxy['h2-prior-knowledge'] = True
            mixed = port()
            client = root / 'reverse.yaml'
            client.write_text(json.dumps({'mixed-port': mixed, 'proxies': [proxy],
                                          'rules': ['MATCH,peer'], 'log-level': 'warning'}))
            with run([args.rill, '-f', client], mixed):
                tcp_echo(connect(mixed, 1, remote)[0], tcp)
                ctrl, relay = connect(mixed, 3, 0)
                with ctrl:
                    udp_echo(udp, relay, b'\0\0\0' + target(remote))
                if proxy['type'] == 'trusttunnel':
                    check_udp_isolation(mixed, udp, remote)
            name = next(v['name'] for v in listeners if v['port'] == proxy['port'])
            if proxy['type'] == 'snell':
                name = f"v{proxy['version']} {proxy.get('mode', 'default')}"
            print(f"PASS rill -> mihomo {proxy['type']} {name} TCP/UDP")

    # Cross-check both directions, including the transition after eight
    # padded frames and a second CONNECT over the same HTTP/2 session.
    for outbound, inbound in ((args.rill, args.mihomo), (args.mihomo, args.rill)):
        listen = port()
        server = root / 'server.yaml'
        server_rules = (['IN-USER,a,DIRECT', 'MATCH,REJECT'] if inbound == args.rill
                        else ['MATCH,DIRECT'])
        server.write_text(json.dumps({
            'listeners': [dict(name='test', type='naive', listen=IP, port=listen,
                               network=['tcp'], users=[dict(username='a', password='localonly')],
                               **tls)],
            'rules': server_rules, 'log-level': 'warning'}))

        def command(binary, config):
            options = ['-d', root] if binary == args.mihomo else []
            return [binary, *options, '-f', config]

        with run(command(inbound, server), listen):
            for version, wrong in ((1, False), (2, False), (2, True)):
                mixed = port()
                client = root / 'naive.yaml'
                client.write_text(json.dumps({
                    'mixed-port': mixed, 'log-level': 'warning',
                    'proxies': [dict(name='hop', type='naive', server=IP, port=listen,
                                     username='a', password='bad' if wrong else 'localonly',
                                     ca=tls['certificate'],
                                     sni='localhost', protocol='https', udp=True,
                                     **{'udp-over-tcp': True, 'udp-over-tcp-version': version})],
                    'rules': ['MATCH,hop']}))
                with run(command(outbound, client), mixed):
                    sock, _ = connect(mixed, 1, remote)
                    if wrong:
                        denied(sock, tcp)
                        print(f'PASS Naive invalid password {outbound} -> {inbound}')
                        continue
                    with sock:
                        sock.sendall(b'hello')
                        peer, _ = tcp.accept()
                        with peer:
                            assert read(peer, 5) == b'hello'
                            for i in range(14):
                                data = bytes([i + 1]) * (16384 + i)
                                peer.sendall(data)
                                assert read(sock, len(data)) == data
                                sock.sendall(data)
                                assert read(peer, len(data)) == data
                        tcp_echo(connect(mixed, 1, remote)[0], tcp)
                    ctrl, relay = connect(mixed, 3, 0)
                    with ctrl:
                        udp_echo(udp, relay, b'\0\0\0' + target(remote))
                    print(f'PASS Naive H2 UoT v{version} {outbound} -> {inbound}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rill', default='target/release/rill')
    socket.setdefaulttimeout(4)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        exercise(parser.parse_args(), Path(tmp), tcp, udp)
