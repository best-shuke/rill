"""Local OpenVPN key-method-2 server for TCP and UDP underlay tests.

Requires the same IP echo fixture and Python dependencies as masque_interop.
No device, route or public VPN account is used.
"""
import argparse
import concurrent.futures
import hmac
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from masque_interop import echo, REMOTE
from named_inbound_interop import IP, connect, port, read, run, target


def expand(secret, seed, size):
    def stream(key, digest):
        a, result = seed, b''
        while len(result) < size:
            a = hmac.digest(key, a, digest)
            result += hmac.digest(key, a + seed, digest)
        return result[:size]

    left = stream(secret[:24], 'md5')
    right = stream(secret[24:], 'sha1')
    return bytes(a ^ b for a, b in zip(left, right))


def serve(listener, tls, udp, bits, wrong):
    conn = listener if udp else listener.accept()[0]
    with conn:
        def recv():
            if udp:
                return conn.recv(65535)
            return bytes(read(conn, int.from_bytes(read(conn, 2), 'big')))

        def send(frame):
            conn.sendall(frame if udp else struct.pack('!H', len(frame)) + frame)

        if udp:
            first, remote = conn.recvfrom(65535)
            conn.connect(remote)
        else:
            first = recv()
        assert first[0] == 56
        client, server = first[1:9], os.urandom(8)
        send(b'\x40' + server + b'\1' + bytes(4) + client + bytes(4))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        control = tls.wrap_bio(incoming, outgoing, server_side=True)
        sequence = 0
        keys = None
        hello = bytearray()
        received = 0
        while received < 2:
            try:
                frame = recv()
            except (EOFError, ConnectionResetError, TimeoutError):
                if wrong and not keys:
                    return
                raise
            if frame[0] == 40:
                continue
            if frame[0] == 72:
                assert keys and frame[:4] == b'H\0\0\x25'
                src = AESGCM(keys[:bits // 8])
                plain = src.decrypt(frame[4:8] + keys[64:72], frame[24:] + frame[8:24], frame[:8])
                response = echo(plain)
                if response is None:
                    continue
                if plain[9] == 17:
                    received += 1
                dst = AESGCM(keys[128:128 + bits // 8])
                sealed = dst.encrypt(frame[4:8] + keys[192:200], response, frame[:8])
                send(frame[:8] + sealed[-16:] + sealed[:-16])
                continue
            assert frame[0] == 32
            offset = 10 + 4 * frame[9] + (8 if frame[9] else 0)
            send(b'(' + server + b'\1' + frame[offset:offset+4] + client)
            incoming.write(frame[offset+4:])
            try:
                control.do_handshake()
                assert not wrong
                data = control.read()
                if not keys:
                    hello.extend(data)
                    if len(hello) < 117:
                        continue
                    assert hello[:5] == b'\0\0\0\0\2'
                    offset = 117
                    fields = []
                    for _ in range(4):
                        n = int.from_bytes(hello[offset:offset+2], 'big')
                        fields.append(hello[offset+2:offset+2+n].rstrip(b'\0'))
                        offset += n + 2
                    if offset > len(hello):
                        continue
                    assert fields[1:3] == [b'alice', b'localonly']
                    random = os.urandom(64)
                    master = expand(hello[5:53], b'OpenVPN master secret' + hello[53:85] + random[:32], 48)
                    keys = expand(master, b'OpenVPN key expansion' + hello[85:117] + random[32:]
                                  + client + server, 256)
                    control.write(b'\0\0\0\0\2' + random + b'\0\3V4\0' + bytes(6))
                else:
                    assert data == b'PUSH_REQUEST\0'
                    control.write(f'PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 37,cipher AES-{bits}-GCM\0'.encode())
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                if wrong:
                    return
                raise
            while outgoing.pending:
                sequence += 1
                send(b' ' + server + b'\0' + sequence.to_bytes(4, 'big') + outgoing.read(900))


def check(args, root, tls, udp, bits, wrong=False):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as listener:
        listener.bind((IP, 0))
        if not udp:
            listener.listen()
        mixed = port()
        ca = (root / ('other' if wrong else 'cert')).read_text()
        proxy = dict(name='hop', type='openvpn', proto='udp' if udp else 'tcp',
                     server=IP, port=listener.getsockname()[1], username='alice',
                     password='localonly', cipher=f'AES-{bits}-GCM', ca=ca, udp=True)
        config = root / 'client.yaml'
        config.write_text(json.dumps({'mixed-port': mixed, 'proxies': [proxy], 'rules': ['MATCH,hop']}))
        with run([args.binary, '-d', root, '-f', config], mixed), concurrent.futures.ThreadPoolExecutor(1) as pool:
            server = pool.submit(serve, listener, tls, udp, bits, wrong)
            try:
                client, _ = connect(mixed, 1, 8080, REMOTE)
                with client:
                    client.sendall(b'hello')
                    if wrong:
                        try:
                            assert not client.recv(1)
                        except ConnectionResetError:
                            pass
                    else:
                        assert read(client, 5) == b'olleh'
                if not wrong:
                    ctrl, relay = connect(mixed, 3, 0)
                    with ctrl, socket.socket(type=socket.SOCK_DGRAM) as sock:
                        header = b'\0\0\0' + target(8080, REMOTE)
                        for data in (b'hello', bytes(range(251))*4):
                            sock.sendto(header + data, (IP, relay))
                            assert sock.recv(65535) == header + data[::-1]
            finally:
                server.result(timeout=8)
        print('PASS OpenVPN', proxy['proto'], bits, 'invalid CA' if wrong else 'TCP/UDP')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='target/release/rill')
    args = parser.parse_args()
    socket.setdefaulttimeout(6)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ['other', 'cert']:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec',
                            '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                            '-keyout', root / 'key', '-out', root / name, '-days', '1',
                            '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1'],
                           check=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / 'cert', root / 'key')
        check(args, root, tls, False, 128)
        check(args, root, tls, True, 256)
        check(args, root, tls, False, 128, wrong=True)
