"""Compare the Hysteria2 Realm HTTP API on rill and mihomo."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import ssl
import tempfile
from named_inbound_interop import IP, identity, port, run


def exercise(args, root, binary, tls):
    listen = port()
    config = root / 'server.yaml'
    config.write_text(json.dumps({
        'listeners': [dict(name='realm', type='hysteria2-realm', listen=IP, port=listen,
                           token='testkey', **{'max-realms-per-ip': 1}, **tls)],
        'rules': ['MATCH,REJECT']}))

    def request(method, path, status, token='testkey', payload=None):
        if tls:
            context = ssl.create_default_context(cadata=tls['certificate'])
            conn = http.client.HTTPSConnection('localhost', listen, timeout=4, context=context)
        else:
            conn = http.client.HTTPConnection(IP, listen, timeout=4)
        conn.request(method, '/v1/' + path, json.dumps(payload) if payload else None,
                     {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        assert response.status == status, (path, response.status, status)
        if method == 'GET':
            return conn, response
        try:
            data = response.read()
            return json.loads(data) if data else None
        finally:
            conn.close()

    cmd = [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]
    with run(cmd, listen), ThreadPoolExecutor(1) as pool:
        peer = {'addresses': ['127.0.0.1:12222', '[::1]:12222']}
        request('POST', 'demo', 401, 'bad', peer)
        request('POST', 'demo', 400, payload={'addresses': []})
        result = request('POST', 'demo', 200, payload=peer)
        token = result['session_id']
        assert result['ttl'] == 60 and len(token) == 32
        request('POST', 'demo', 409, payload=peer)
        request('POST', 'second', 429, payload=peer)
        request('POST', 'demo/heartbeat', 401)
        conn, stream = request('GET', 'demo/events', 200, token)
        try:
            def event(name):
                assert stream.readline().strip() == b'event: ' + name
                data = json.loads(stream.readline().removeprefix(b'data: '))
                assert not stream.readline().strip()
                return data

            request('POST', 'demo/heartbeat', 200, token)
            assert event(b'heartbeat_ack') == {'ttl': 60}
            attempt = dict(nonce='12' * 16, obfs='34' * 32, **peer)
            future = pool.submit(request, 'POST', 'demo/connect', 200, 'testkey', attempt)
            assert event(b'punch') == attempt
            fresh = {'addresses': ['127.0.0.1:33333']}
            reply = 'demo/connects/' + attempt['nonce']
            request('POST', reply, 204, token, fresh)
            assert future.result() == {**attempt, **fresh}
            request('POST', reply, 404, token, fresh)
            request('DELETE', 'demo', 204, token)
            assert not stream.read()
            request('POST', 'demo/heartbeat', 401, token)
        finally:
            conn.close()
    print('PASS realm', binary, 'TLS' if tls else 'HTTP')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rill', default='target/release/rill')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for tls in ({}, identity(root)):
            for binary in (args.rill, args.mihomo):
                exercise(args, root, binary, tls)
