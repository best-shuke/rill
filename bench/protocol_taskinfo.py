"""Measure macOS process counters and serial echo latency (default 4 KiB).

Samples cover the proxy process, including its background tasks. The test
drives both ends of the connection from one thread to check payloads without
an echo task. Its elapsed times are separate from throughput_interleaved.
"""
import argparse
from contextlib import ExitStack
import csv
import ctypes
from itertools import permutations
import math
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time

from protocol_interleaved import endpoints, IP, PROTOCOLS
from named_inbound_interop import connect, read


# Darwin sys/proc_info.h: six uint64_t fields, then twelve int32_t fields.
TASK = struct.Struct('=6Q12i')
PROC_PIDTASKINFO = 4
LABELS = ('rill', 'mihomo', 'before')


def counters(info, pid):
    data = ctypes.create_string_buffer(TASK.size)
    if info(pid, PROC_PIDTASKINFO, 0, data, TASK.size) != TASK.size:
        raise OSError(ctypes.get_errno(), f'proc_pidinfo failed for {pid}')
    # pti_syscalls_unix, pti_csw. These counters are 32-bit on Darwin.
    values = TASK.unpack(data.raw)
    return values[13:15], values[2:4]


def exchange(client, peer, count, size=4096, samples=None):
    data = os.urandom(size)
    for _ in range(count):
        if samples is not None:
            start = time.perf_counter_ns()
        client.sendall(data)
        peer.sendall(read(peer, len(data)))
        if read(client, len(data)) != data:
            raise ValueError('bad echo')
        if samples is not None:
            samples.append(time.perf_counter_ns() - start)


def first_echo(proxy, listener, count, size, samples):
    """Measure from the initial SOCKS connect through first verified echo."""
    target = listener.getsockname()[1]
    data = os.urandom(size)
    for _ in range(count):
        start = time.perf_counter_ns()
        client, _ = connect(proxy, 1, target)
        with client:
            client.sendall(data)
            with listener.accept()[0] as peer:
                peer.sendall(read(peer, size))
                if read(client, size) != data:
                    raise ValueError('bad first echo')
                samples.append(time.perf_counter_ns() - start)


def measure(args, info, writer):
    with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
        pids = {}
        addresses = stack.enter_context(endpoints(args, Path(root), pids=pids))
        listener = stack.enter_context(socket.socket())
        listener.bind((IP, 0))
        listener.listen()
        role = 'server' if args.path.endswith('-in') else 'client'
        channels = []
        for i, address in enumerate(addresses):
            proxy = int(address.rsplit(':', 1)[1])
            client, _ = connect(proxy, 1, listener.getsockname()[1])
            stack.enter_context(client)
            # Some proxies defer dialing until the first application byte.
            client.sendall(b'x')
            peer = stack.enter_context(listener.accept()[0])
            peer.sendall(read(peer, 1))
            if read(client, 1) != b'x':
                raise ValueError('bad initial echo')
            exchange(client, peer, 64)
            channels.append((client, peer, pids[f'{role}-{i}']))

        for size in args.sizes or [4096]:
            for iteration, order in enumerate(permutations(range(len(channels)))):
                for i in order:
                    client, peer, pid = channels[i]
                    samples = [] if args.sizes else None
                    before, cpu_start = counters(info, pid)
                    start = time.perf_counter_ns()
                    if args.fresh:
                        proxy = int(addresses[i].rsplit(':', 1)[1])
                        try:
                            first_echo(proxy, listener, args.count, size, samples)
                        except (OSError, EOFError, ValueError) as exc:
                            raise RuntimeError(
                                f'{args.path} {LABELS[i]} round {iteration}, {size} bytes, '
                                f'failed after {len(samples)}/{args.count} fresh connections'
                            ) from exc
                    else:
                        exchange(client, peer, args.count, size, samples)
                    elapsed = time.perf_counter_ns() - start
                    after, cpu_end = counters(info, pid)
                    deltas = [(b - a) % (1 << 32) for a, b in zip(before, after)]
                    row = [args.path, iteration, LABELS[i], args.count, elapsed, *deltas]
                    if samples is not None:
                        samples.sort()
                        row.extend(['fresh' if args.fresh else 'warm', size])
                        row.extend(samples[math.ceil(q * len(samples)) - 1] for q in (.50, .95, .99))
                        row.extend(b - a for a, b in zip(cpu_start, cpu_end))
                    writer.writerow(row)


def idle(args, info, writer):
    """Measure the process footprint after draining 16 and 256 live streams."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < 1024:
        resource.setrlimit(resource.RLIMIT_NOFILE, (1024, hard))

    def memory(pid):
        # Darwin rusage_info_v0, UUID followed by ten uint64_t fields.
        data = (ctypes.c_uint64 * 12)()
        if info(pid, 0, ctypes.byref(data)) != 0:
            raise OSError(ctypes.get_errno(), f'proc_pid_rusage failed for {pid}')
        return data[8] // 1024, data[9] // 1024

    def echo(client, listener, stack, peer=None):
        data = os.urandom(args.idle_bytes or 4096)
        client.sendall(data)
        if peer is None:
            peer = stack.enter_context(listener.accept()[0])
        peer.sendall(read(peer, len(data)))
        if read(client, len(data)) != data:
            raise ValueError('bad idle connection echo')
        return peer

    for iteration in range(4):
        with tempfile.TemporaryDirectory() as root, ExitStack() as processes:
            pids = {}
            addresses = processes.enter_context(endpoints(args, Path(root), pids=pids))
            listener = processes.enter_context(socket.socket())
            listener.bind((IP, 0))
            listener.listen()
            role = 'server' if args.path.endswith('-in') else 'client'
            for i in ((0, 2) if iteration % 2 == 0 else (2, 0)):
                with ExitStack() as stack:
                    pid = pids[f'{role}-{i}']
                    proxy = int(addresses[i].rsplit(':', 1)[1])
                    pairs = []
                    samples = []
                    for total, delay in ((16, .2), (256, .5)):
                        while len(pairs) < total:
                            client, _ = connect(proxy, 1, listener.getsockname()[1])
                            stack.enter_context(client)
                            pairs.append((client, echo(client, listener, stack)))
                        time.sleep(delay)
                        samples.extend(memory(pid))
                    for client, peer in reversed(pairs):
                        echo(client, listener, stack, peer)
                    writer.writerow([args.path, iteration, LABELS[i], *samples])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rill', default='target/release/rill')
    parser.add_argument('--mihomo', required=True)
    parser.add_argument('--baseline', required=True)
    parser.add_argument('--paths', nargs='+', choices=['direct', *[
        f'{proto}-{role}' for proto in PROTOCOLS for role in ('in', 'out')
    ]], default=['direct', 'socks5-out', 'vless-out', 'trojan-out'])
    parser.add_argument('--count', type=int,
                        help='echoes per program per round (default 100 fresh, 10000 warm)')
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sizes', type=int, nargs='+',
                      help='also sample individual RTTs and CPU counters at these payload sizes')
    mode.add_argument('--idle', action='store_true',
                        help='compare memory for 16 and 256 drained connections in both rill builds')
    parser.add_argument('--idle-bytes', type=int,
                        help='echo size before and after each idle measurement (default 4096)')
    parser.add_argument('--fresh', action='store_true',
                        help='use a new SOCKS connection per sample (requires --sizes)')
    parser.set_defaults(compare_workers=None)
    args = parser.parse_args()
    if args.count is None:
        # Six orderings × three programs, each with several loopback TCP
        # connections per echo. Avoid a default burst of 180,000 dials.
        args.count = 100 if args.fresh else 10000
    if sys.platform != 'darwin' or args.count < 1:
        parser.error('requires macOS and a positive exchange count')
    if args.fresh and not args.sizes:
        parser.error('--fresh requires --sizes')
    if args.idle_bytes is not None and (not args.idle or not 1 <= args.idle_bytes <= 65536):
        parser.error('--idle-bytes requires --idle and a size between 1 and 65536')
    if args.sizes and (min(args.sizes) < 1 or max(args.sizes) > 16384):
        parser.error('use serial payload sizes between 1 and 16384 bytes')
    if len(set(args.paths)) != len(args.paths) or (args.sizes and len(set(args.sizes)) != len(args.sizes)):
        parser.error('duplicate path or payload size')
    socket.setdefaulttimeout(10)
    lib = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    if args.idle:
        info = lib.proc_pid_rusage
        info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p)
        fields = ['rss16_kib', 'footprint16_kib', 'rss256_kib', 'footprint256_kib']
        collect = idle
    else:
        info = lib.proc_pidinfo
        info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
        fields = ['count', 'elapsed_ns', 'unix_calls', 'context_switches']
        if args.sizes:
            fields.extend(['mode', 'size', 'p50_ns', 'p95_ns', 'p99_ns', 'user_ticks', 'system_ticks'])
        collect = measure
    partial = args.output.with_suffix('.partial.csv')
    with partial.open('w', newline='') as output:
        writer = csv.writer(output, lineterminator='\n')
        writer.writerow(['path', 'round', 'binary', *fields])
        for path in args.paths:
            args.path = path
            collect(args, info, writer)
    partial.replace(args.output)


if __name__ == '__main__':
    main()
