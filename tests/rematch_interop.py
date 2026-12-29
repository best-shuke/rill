"""Exercise inline, grouped and cyclic rematch actions on two real kernels."""
import argparse
import json
from pathlib import Path
import socket
import tempfile
from named_inbound_interop import IP, connect, denied, port, run, target, tcp_echo, udp_echo


def exercise(args, root, tcp, udp, binary):
    remote = tcp.getsockname()[1]
    proxy = dict(name='again', type='rematch', **{'target-rematch-name': 'two'})
    for case in ('inline', 'group', 'block', 'cycle'):
        mixed = port()
        config = root / 'client.yaml'
        rules = ['REMATCH-NAME,one/two,DIRECT', 'MATCH,again']
        cfg = {'mixed-port': mixed, 'proxies': [proxy], 'rules': rules}
        if case == 'group':
            cfg['proxy-groups'] = [dict(name='select-again', type='select', proxies=['again'])]
            rules[-1] = 'MATCH,select-again'
        if case == 'block':
            cfg['proxies'] = [{**proxy, 'target-sub-rule': 'stage'}]
            cfg['sub-rules'] = {'stage': ['REMATCH-NAME,two,DIRECT', 'MATCH,REJECT']}
            cfg['rules'] = ['REMATCH-NAME,two,REJECT', 'MATCH,again']
        if case == 'cycle':
            cfg['rules'] = ['MATCH,again']
        config.write_text(json.dumps(cfg))
        cmd = [binary, *(['-d', root] if binary == args.mihomo else []), '-f', config]
        with run(cmd, mixed):
            sock, _ = connect(mixed, 1, remote)
            if case == 'cycle':
                denied(sock, tcp)
            else:
                tcp_echo(sock, tcp)
                ctrl, relay = connect(mixed, 3, 0)
                with ctrl:
                    udp_echo(udp, relay, b'\0\0\0' + target(remote))
        print('PASS rematch', binary, case)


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
        for binary in (args.rill, args.mihomo):
            exercise(args, Path(tmp), tcp, udp, binary)
