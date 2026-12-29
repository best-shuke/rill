"""Local CONNECT-IP peer for H2 capsules and H3 datagrams. Requires aioquic, h2, dpkt."""
import argparse
import asyncio
import base64
import json
from ipaddress import ip_address
from pathlib import Path
import socket
import ssl
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DatagramReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
import dpkt
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived, DataReceived
from named_inbound_interop import IP, connect, identity, port, read, run, target

REMOTE = '192.0.2.1'


def echo(data, local='10.8.0.2', remote=REMOTE):
    # A single-segment loopback echo service inside this mock tunnel.
    v6 = data[0] >> 4 == 6
    ip = dpkt.ip6.IP6(data) if v6 else dpkt.ip.IP(data)
    assert ip.src == ip_address(local).packed and ip.dst == ip_address(remote).packed
    layer = ip.data
    if isinstance(layer, dpkt.udp.UDP):
        reply = dpkt.udp.UDP(sport=layer.dport, dport=layer.sport, data=layer.data[::-1],
                             ulen=len(layer.data) + 8)
    else:
        assert isinstance(layer, dpkt.tcp.TCP)
        syn = bool(layer.flags & dpkt.tcp.TH_SYN)
        fin = bool(layer.flags & dpkt.tcp.TH_FIN)
        if not (syn or fin or layer.data):
            return None
        reply = dpkt.tcp.TCP(sport=layer.dport, dport=layer.sport,
                             seq=100 if syn else layer.ack,
                             ack=(layer.seq + len(layer.data) + syn + fin) % 2**32,
                             flags=dpkt.tcp.TH_ACK | (dpkt.tcp.TH_SYN if syn else 0)
                             | (dpkt.tcp.TH_FIN if fin else 0), data=layer.data[::-1])
    if v6:
        return bytes(dpkt.ip6.IP6(src=ip.dst, dst=ip.src, nxt=ip.nxt,
                                  plen=len(reply), hlim=64, data=reply))
    return bytes(dpkt.ip.IP(src=ip.dst, dst=ip.src, p=ip.p, data=reply))


async def h2_server(reader, writer):
    conn = H2Connection(config=H2Configuration(client_side=False, validate_inbound_headers=False))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    buf = bytearray()
    while data := await reader.read(16384):
        for event in conn.receive_data(data):
            if isinstance(event, RequestReceived):
                headers = dict(event.headers)
                assert headers[b':method'] == b'CONNECT'
                assert headers[b'cf-connect-proto'] == b'cf-connect-ip'
                conn.send_headers(event.stream_id, [(b':status', b'200')])
            elif isinstance(event, DataReceived):
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                buf.extend(event.data)
                while len(buf) >= 2:
                    assert buf[0] == 0
                    size = 1 << (buf[1] >> 6)
                    if len(buf) < 1 + size:
                        break
                    length = int.from_bytes(buf[1:1+size], 'big') & ((1 << (8*size-2))-1)
                    if len(buf) < 1 + size + length:
                        break
                    reply = echo(bytes(buf[1+size:1+size+length]))
                    del buf[:1+size+length]
                    if reply:
                        frame = b'\0' + (0x4000 + len(reply)).to_bytes(2, 'big') + reply
                        conn.send_data(event.stream_id, frame)
        writer.write(conn.data_to_send())
        await writer.drain()
    writer.close()


class Peer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic, enable_datagrams=True)

    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived):
                fields = dict(item.headers)
                assert fields[b':protocol'] == b'cf-connect-ip'
                assert fields[b'capsule-protocol'] == b'?1'
                self.http.send_headers(item.stream_id, [(b':status', b'200'),
                                                       (b'capsule-protocol', b'?1')])
            if isinstance(item, DatagramReceived):
                assert item.data[0] == 0
                reply = echo(item.data[1:])
                if reply:
                    self.http.send_datagram(item.stream_id, b'\0' + reply)
        self.transmit()


def exercise(root, binary, listen, network, pub, private):
    mixed = port()
    config = root / 'client.yaml'
    proxy = dict(name='hop', type='masque', network=network, server=IP, port=listen,
                 sni='localhost', uri='https://localhost/', udp=True, ip='10.8.0.2',
                 **{'private-key': private, 'public-key': pub})
    config.write_text(json.dumps({'mixed-port': mixed, 'proxies': [proxy], 'rules': ['MATCH,hop']}))
    with run([binary, '-f', config], mixed):
        client, _ = connect(mixed, 1, 8080, REMOTE)
        with client:
            client.sendall(b'hello')
            assert read(client, 5) == b'olleh'
        ctrl, relay = connect(mixed, 3, 0)
        with ctrl, socket.socket(type=socket.SOCK_DGRAM) as sock:
            header = b'\0\0\0' + target(8080, REMOTE)
            for data in (b'hello', bytes(range(251))*4):
                sock.sendto(header + data, (IP, relay))
                assert sock.recv(65535) == header + data[::-1]
        print('PASS MASQUE', network, 'TCP and UDP')


async def main(args, root):
    tls = identity(root)
    pk = x509.load_pem_x509_certificate(tls['certificate'].encode()).public_key()
    pub = base64.b64encode(pk.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
    key = ec.generate_private_key(ec.SECP256R1())
    private = base64.b64encode(key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.TraditionalOpenSSL,
                                                ser.NoEncryption()))
    for network in args.network:
        listen = port()
        if network == 'h2':
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / 'cert', root / 'key')
            context.set_alpn_protocols(['h2'])
            server = await asyncio.start_server(h2_server, IP, listen, ssl=context)
        else:
            config = QuicConfiguration(is_client=False, alpn_protocols=['h3'],
                                       max_datagram_frame_size=65535)
            config.load_cert_chain(root / 'cert', root / 'key')
            server = await serve(IP, listen, configuration=config, create_protocol=Peer)
        try:
            await asyncio.to_thread(exercise, root, args.rill, listen, network, pub.decode(), private.decode())
        finally:
            server.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rill', default='target/release/rill')
    parser.add_argument('--network', nargs='+', default=['h2', 'h3'])
    socket.setdefaulttimeout(5)
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(main(parser.parse_args(), Path(tmp)))
