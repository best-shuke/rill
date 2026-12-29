"""Validate SSR client records from rill and mihomo against an independent peer."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import urllib.parse
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from named_inbound_interop import IP, connect, port, read, run, target

KEY = hashlib.md5(b'loopback').digest()
DEST = target(8080)


def u16(n):
    return struct.pack('<H', n)


def u32(n):
    return struct.pack('<I', n)


def ciphers(iv):
    return Cipher(algorithms.AES(KEY), modes.CTR(iv))


def check(binary, args, root, tcp, udp, protocol, obfs):
    mixed = port()
    config = root / 'client.yaml'
    aes = protocol.startswith('auth_aes')
    digest = 'md5' if protocol.endswith('md5') else 'sha1'
    user = hashlib.new(digest, b'localuser').digest()
    fields = {'protocol-param': '17:localuser'} if aes else {}
    config.write_text(json.dumps({
        'mixed-port': mixed, 'proxies': [dict(name='hop', type='ssr', server=IP,
            port=tcp.getsockname()[1], password='loopback', cipher='aes-128-ctr',
            protocol=protocol, obfs=obfs, udp=True, **fields)], 'rules': ['MATCH,hop']}))
    cmd = [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]
    with run(cmd, mixed):
        client, _ = connect(mixed, 1, 8080)
        client.sendall(b'hello')
        peer, _ = tcp.accept()
        with peer, client:
            buf = bytearray()
            if obfs != 'plain':
                while b'\r\n\r\n' not in buf:
                    buf.extend(read(peer, 1))
                verb, path, _ = bytes(buf).split(b' ', 2)
                assert verb == (b'GET' if obfs == 'http_simple' else b'POST')
                buf = bytearray(urllib.parse.unquote_to_bytes(path[1:]))
                peer.sendall(b'HTTP/1.1 200 OK\r\n\r\n')

            def take(n):
                if len(buf) < n:
                    buf.extend(read(peer, n - len(buf)))
                b = bytes(buf[:n])
                del buf[:n]
                return b

            iv = take(16)
            decrypt = ciphers(iv).decryptor().update
            if aes:
                first = decrypt(take(31))
                assert first[1:7] == hmac.digest(iv + KEY, first[:1], digest)[:6]
                assert first[7:11] == u32(17)
                assert first[27:] == hmac.digest(iv + KEY, first[7:27], digest)[:4]
                k = hashlib.md5(base64.b64encode(user) + protocol.encode()).digest()
                header = Cipher(algorithms.AES(k), modes.ECB()).decryptor().update(first[11:27])
                n, pad = struct.unpack('<HH', header[12:])
                first += decrypt(take(n - 31))
                assert first[-4:] == hmac.digest(user, first[:-4], digest)[:4]
                assert first[31 + pad:-4] == DEST
            elif protocol != 'origin':
                length = decrypt(take(2))
                first = length + decrypt(take(int.from_bytes(length, 'big') - 2))
                assert first[2:6] == u32(zlib.crc32(length + protocol.encode() + KEY))
                assert first[-10:] == hmac.digest(iv + KEY, first[:-10], digest)[:10]
                pad = first[6] if first[6] != 255 else int.from_bytes(first[7:9], 'big')
                assert first[18 + pad:-10] == DEST
            else:
                assert decrypt(take(len(DEST))) == DEST
            reply = b'world'
            if protocol == 'origin':
                assert decrypt(take(5)) == b'hello'
            else:
                order = 'little' if aes else 'big'
                def tag(data, header):
                    if aes:
                        return hmac.digest(user + u32(1), data, digest)[:2 if header else 4]
                    return u32(zlib.crc32(data))[:2] if header else u32(zlib.adler32(data))
                word = decrypt(take(2))
                frame = word + decrypt(take(int.from_bytes(word, order) - 2))
                assert frame[2:4] == tag(word, True)
                assert frame[-4:] == tag(frame[:-4], False)
                pad = frame[4] if frame[4] != 255 else int.from_bytes(frame[5:7], order)
                assert frame[4 + pad:-4] == b'hello'
                size = (len(reply) + 9).to_bytes(2, order)
                reply = size + tag(size, True) + b'\1' + reply
                reply += tag(reply, False)
            iv = os.urandom(16)
            peer.sendall(iv[:7])
            peer.sendall(iv[7:] + ciphers(iv).encryptor().update(reply))
            assert read(client, 5) == b'world'
        control, relay = connect(mixed, 3, 0)
        with control, socket.socket(type=socket.SOCK_DGRAM) as sock:
            data = DEST + b'hello'
            sock.sendto(b'\0\0\0' + data, (IP, relay))
            wire, addr = udp.recvfrom(65535)
            plain = ciphers(wire[:16]).decryptor().update(wire[16:])
            expected = data
            if aes:
                expected += u32(17)
                expected += hmac.digest(user, expected, digest)[:4]
                data += hmac.digest(KEY, data, digest)[:4]
            assert plain == expected
            iv = os.urandom(16)
            udp.sendto(iv + ciphers(iv).encryptor().update(data), addr)
            assert sock.recv(65535) == b'\0\0\0' + DEST + b'hello'
    print('PASS SSR', binary, protocol, obfs)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rill', default='target/release/rill')
    args = parser.parse_args()
    socket.setdefaulttimeout(4)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, port()))
        tcp.listen()
        udp.bind(tcp.getsockname())
        for protocol in ('origin', 'auth_sha1_v4', 'auth_aes128_sha1', 'auth_aes128_md5'):
            for obfs in ('plain', 'http_simple', 'http_post'):
                for binary in (args.rill, args.mihomo):
                    check(binary, args, Path(tmp), tcp, udp, protocol, obfs)
