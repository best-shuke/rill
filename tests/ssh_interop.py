"""Local direct-tcpip test. Requires asyncssh and an ssh-enabled rill build."""
import argparse
import asyncio
import json
from pathlib import Path
import socket
import tempfile

import asyncssh

from named_inbound_interop import IP, connect, denied, port, run, tcp_echo


async def main(args):
    host = asyncssh.generate_private_key('ssh-ed25519')
    user = asyncssh.generate_private_key('ssh-ed25519')
    sessions = []

    class Server(asyncssh.SSHServer):
        def connection_made(self, conn):
            sessions.append(conn)

        def password_auth_supported(self):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return (username, password) == ('local', 'test')

        def validate_public_key(self, username, key):
            return username == 'local' and key == user.convert_to_public()

        def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
            return dest_host == IP and dest_port == remote

    def exercise(home, ssh_port):
        key = host.export_public_key().decode().strip()
        for mode in ('password', 'private-key', 'wrong-host', 'wrong-password'):
            proxy = dict(name='hop', type='ssh', server=IP, port=ssh_port, username='local')
            proxy['host-key'] = [user.export_public_key().decode() if mode == 'wrong-host' else key]
            proxy['host-key-algorithms'] = ['ssh-ed25519']
            if mode == 'private-key':
                proxy['private-key'] = user.export_private_key('openssh', passphrase='pass').decode()
                proxy['private-key-passphrase'] = 'pass'
            else:
                proxy['password'] = 'bad' if mode == 'wrong-password' else 'test'
            mixed = port()
            cfg = home / 'client.yaml'
            cfg.write_text(json.dumps({'strict': True, 'mixed-port': mixed,
                                       'proxies': [proxy], 'rules': ['MATCH,hop']}))
            start = len(sessions)
            with run([args.rill, '-f', cfg], mixed):
                client, _ = connect(mixed, 1, remote)
                if mode.startswith('wrong'):
                    denied(client, tcp)
                else:
                    other, _ = connect(mixed, 1, remote)
                    tcp_echo(client, tcp)
                    tcp_echo(other, tcp)
                assert len(sessions) == start + 1
                print('PASS ssh', mode)

    with tempfile.TemporaryDirectory() as home, socket.socket() as tcp:
        tcp.settimeout(8)
        tcp.bind((IP, 0))
        tcp.listen()
        remote = tcp.getsockname()[1]
        async with await asyncssh.create_server(Server, IP, 0, server_host_keys=[host]) as listener:
            await asyncio.to_thread(exercise, Path(home), listener.get_port())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rill', default='target/release/rill')
    socket.setdefaulttimeout(8)
    asyncio.run(main(parser.parse_args()))
