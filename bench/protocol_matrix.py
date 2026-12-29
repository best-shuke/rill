"""Measure both roles of the protocols shared by the two loopback kernels."""
import argparse
import csv
from itertools import permutations
import json
import math
from pathlib import Path
from statistics import median
import subprocess
import sys

from protocol_interleaved import PROTOCOLS

# Both the request and echo contribute to the benchmark's byte count.
TRANSFER_BYTES = (2 * 4096 * 10000, 2 * (1 << 20) * 10, 2 * (64 << 20))
PATHS = [f'{proto}-{role}' for proto in PROTOCOLS for role in ('in', 'out')]


def measure(args, name, orders, extra):
    out = args.output / (name + '.json')
    if not args.summarize:
        with (args.output / (name + '.log')).open('w') as log:
            subprocess.run([sys.executable, '-Bu', Path(__file__).with_name('protocol_interleaved.py'),
                            '--mihomo', args.mihomo, '--rill', args.rill, '--bench', args.bench,
                            '--path', name, '--rounds', str(args.rounds), '--output', out, *extra],
                           stdout=log, stderr=subprocess.STDOUT, check=True)
    records = json.loads(out.read_text())
    expected = [(r, j) for r in range(args.rounds) for j in orders[r % len(orders)]]
    if [(r['round'], r['variant']) for r in records] != expected:
        raise ValueError(f'wrong order or incomplete rounds in {out}')
    for row in records:
        workloads = row['throughput']
        if tuple(v['total_bytes'] for v in workloads) != TRANSFER_BYTES:
            raise ValueError(f'workload sizes changed in {out}')
        for v in workloads:
            duration = v['elapsed_secs']
            if not math.isfinite(duration) or duration <= 0 or not math.isclose(
                    v['gbps'], 8 * v['total_bytes'] / duration / 1e9):
                raise ValueError(f'invalid throughput sample in {out}')
    return records


def main(args):
    args.output.mkdir(parents=True, exist_ok=args.summarize)
    kernels = ['rill', 'mihomo']
    extra = []
    if args.baseline:
        kernels.append('before')
        extra = ['--baseline', args.baseline]
    elif args.compare_workers:
        kernels.append(f'rill-workers-{args.compare_workers}')
        extra = ['--compare-workers', str(args.compare_workers)]
    orders = list(permutations(range(len(kernels))))
    failures = []
    partial = args.output / 'samples.partial.csv'
    with partial.open('w', newline='') as file:
        writer = csv.writer(file, lineterminator='\n')
        writer.writerow(['path', 'round', 'binary', '4KiB_x10000_s', '1MiB_x10_s', '64MiB_s'])
        for name in args.paths:
            try:
                records = measure(args, name, orders, extra)
            except (subprocess.CalledProcessError, FileNotFoundError) as error:
                print(name, error, file=sys.stderr)
                failures.append(name)
                continue
            for row in records:
                writer.writerow([name, row['round'], kernels[row['variant']],
                                 *(v['elapsed_secs'] for v in row['throughput'])])
            file.flush()
            results = []
            for i in range(len(TRANSFER_BYTES)):
                rates = [median(r['throughput'][i]['gbps'] for r in records
                                if r['variant'] == j) for j in range(len(kernels))]
                figures = ' / '.join(f'{v:.3f}' for v in rates)
                results.append(f'{figures} ({rates[0] / rates[1] - 1:+.1%})')
            print('|', name, '|', ' | '.join(results), '|', flush=True)
    if failures:
        raise SystemExit('Incomplete measurements for ' + ', '.join(failures))
    partial.replace(args.output / 'samples.csv')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rill', default='target/release/rill')
    parser.add_argument('--bench', default='target/release/examples/throughput_interleaved')
    parser.add_argument('--mihomo', default='mihomo')
    parser.add_argument('--rounds', type=int, default=4)
    extra = parser.add_mutually_exclusive_group()
    extra.add_argument('--baseline', help='include an earlier rill as the third binary')
    extra.add_argument('--compare-workers', type=int, help='include rill with this many Tokio workers')
    parser.add_argument('--paths', nargs='+', choices=['direct', *PATHS], default=PATHS,
                        help='select TCP paths, optionally including the single-hop direct control')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--summarize', action='store_true', help='reuse existing JSON samples')
    options = parser.parse_args()
    if options.rounds <= 0 or options.rounds % 2:
        parser.error('use a positive even number of rounds')
    if options.compare_workers is not None and options.compare_workers < 1:
        parser.error('expected a positive worker count')
    if (options.baseline or options.compare_workers) and options.rounds % 6:
        parser.error('three-way comparisons require a multiple of six rounds')
    if len(set(options.paths)) != len(options.paths):
        parser.error('duplicate paths')
    main(options)
