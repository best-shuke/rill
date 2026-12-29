"""Compare warmed UDP round trips over SOCKS5, alternating kernel order."""
import argparse
from contextlib import ExitStack
import csv
from pathlib import Path
import socket
from statistics import median
import tempfile
from time import perf_counter_ns

from protocol_interleaved import IP, PROTOCOLS, endpoints
from named_inbound_interop import connect, target

SIZES = (64, 900)
PATHS = [f'{proto}-{role}' for proto in PROTOCOLS if proto != 'http' for role in ('in', 'out')]


def exchange(channel, echo, header, size, packets):
    sock, relay = channel
    padding = bytes(size - 4)
    samples = []
    for seq in range(packets):
        payload = seq.to_bytes(4, 'big') + padding
        packet = header + payload
        start = perf_counter_ns()
        sock.sendto(packet, relay)
        request, peer = echo.recvfrom(65535)
        echo.sendto(request, peer)
        reply = sock.recv(65535)
        samples.append(perf_counter_ns() - start)
        if request != payload or reply != packet:
            raise ValueError(f'wrong UDP endpoint, sequence or payload at packet {seq}')
    samples.sort()
    return median(samples) / 1000, samples[(95 * packets - 1) // 100] / 1000


def measure(args, writer):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        echo = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        echo.bind((IP, 0))
        header = b'\0\0\0' + target(echo.getsockname()[1])
        channels = []
        for address in stack.enter_context(endpoints(args, Path(tmp), udp=True)):
            control, relay = connect(int(address.split(':')[-1]), 3, 0)
            stack.enter_context(control)
            sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            channels.append((sock, (IP, relay)))
        for channel in channels:
            for size in SIZES:
                exchange(channel, echo, header, size, 32)
        measurements = {size: [[], []] for size in SIZES}
        for iteration in range(args.rounds):
            for index in (0, 1):
                variant = index ^ (iteration % 2)
                for size in SIZES:
                    p50, p95 = exchange(channels[variant], echo, header, size, args.packets)
                    measurements[size][variant].append(p50)
                    writer.writerow([args.path, iteration, ('rill', 'mihomo')[variant],
                                     size, args.packets, p50, p95])
        for size, groups in measurements.items():
            a, b = map(median, groups)
            print(f'{args.path} {size}B rill {a:.2f} us mihomo {b:.2f} us', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', required=True)
    parser.add_argument('--rill', default='target/release/rill')
    parser.add_argument('--path', choices=PATHS)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rounds', type=int, default=4)
    parser.add_argument('--packets', type=int, default=1000)
    parser.set_defaults(compare_workers=None)
    options = parser.parse_args()
    if options.rounds <= 0 or options.rounds % 2 or options.packets <= 0:
        parser.error('use a positive even round count and a positive packet count')
    socket.setdefaulttimeout(5)
    partial = options.output.with_suffix('.partial.csv')
    with partial.open('w', newline='') as f:
        rows = csv.writer(f, lineterminator='\n')
        rows.writerow(['path', 'round', 'binary', 'payload_bytes', 'packets', 'p50_us', 'p95_us'])
        for name in ([options.path] if options.path else PATHS):
            options.path = name
            print(f'Measuring {name}', flush=True)
            measure(options, rows)
            f.flush()
    partial.replace(options.output)
