"""Validate TCP or UDP samples and summarize paired rounds."""
import argparse
import csv
from itertools import permutations
import math
from pathlib import Path
from statistics import median

from protocol_matrix import PATHS as TCP_PATHS, TRANSFER_BYTES
from protocol_udp import PATHS as UDP_PATHS, SIZES

KERNELS = ('rill', 'mihomo')
DURATIONS = ('4KiB_x10000_s', '1MiB_x10_s', '64MiB_s')


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f'invalid observation {value}')
    return number


def gap_table(results, udp, rounds):
    gaps = []
    for metric, paths in results.items():
        for name, (rill, mihomo) in paths.items():
            a, b = median(rill), median(mihomo)
            deficit = (a - b if udp else b - a) / b
            if deficit > 0:
                losses = sum(x > y if udp else x < y for x, y in zip(rill, mihomo))
                gaps.append((deficit, name, metric, a, b, losses))
    print('| path | workload | rill | mihomo | deficit | rounds behind |')
    print('|---|---|---:|---:|---:|---:|')
    for deficit, name, metric, a, b, losses in sorted(gaps, reverse=True):
        print(f'| {name} | {metric} | {a:.3f} | {b:.3f} | {deficit:.2%} | {losses}/{rounds} |')
    consistent = sum(row[-1] == rounds for row in gaps)
    print(f'{len(gaps)} slower medians, {consistent} behind in every round')


def three_way(rows, rounds, variant, check_leads=False):
    """Accept a subset of TCP paths, each with every ordering equally represented."""
    kernels = (*KERNELS, variant)
    orders = list(permutations(kernels))
    if rounds <= 0 or rounds % len(orders):
        raise ValueError('expected a positive multiple of six rounds')
    expected = [(r, k) for r in range(rounds) for k in orders[r % len(orders)]]
    reference, candidate = ('before', 'rill') if variant == 'before' else ('rill', variant)
    lost = []
    leads = 0
    print(f'| path | workload | {reference} | {candidate} | mihomo | '
          f'vs {reference} | vs mihomo | wins vs mihomo |')
    print('|---|---|---:|---:|---:|---:|---:|---:|')
    for name in dict.fromkeys(row['path'] for row in rows):
        if name != 'direct' and name not in TCP_PATHS:
            raise ValueError(f'unknown TCP path {name}')
        samples = [row for row in rows if row['path'] == name]
        if [(int(row['round']), row['binary']) for row in samples] != expected:
            raise ValueError(f'{name} has missing, duplicate or out-of-order samples')
        for key, count in zip(DURATIONS, TRANSFER_BYTES):
            rates = {k: [8 * count / positive(row[key]) / 1e9
                         for row in samples if row['binary'] == k] for k in kernels}
            a, b, old = (median(rates[k]) for k in (candidate, 'mihomo', reference))
            wins = sum(x > y for x, y in zip(rates[candidate], rates['mihomo']))
            # Use the same peer in the same run, before display rounding.
            if old > b:
                leads += 1
                if a <= b:
                    lost.append(f'{name} {key[:-2]} ({old / b - 1:+.2%} to {a / b - 1:+.2%})')
            print(f'| {name} | {key[:-2]} | {old:.3f} | {a:.3f} | {b:.3f} | '
                  f'{a / old - 1:+.1%} | {a / b - 1:+.1%} | {wins}/{rounds} |')
    if check_leads:
        if lost:
            raise SystemExit('Lost throughput leads over mihomo\n' + '\n'.join(lost))
        print(f'Retained all {leads} previous throughput leads over mihomo')


def latency_table(rows):
    """Validate the six permutations from protocol_taskinfo --sizes."""
    kernels = (*KERNELS, 'before')
    order = [(i, k) for i, seq in enumerate(permutations(kernels)) for k in seq]
    counts = {int(row['count']) for row in rows}
    if len(counts) != 1 or min(counts) <= 0:
        raise ValueError('inconsistent sample counts')
    groups = {}
    for row in rows:
        key = row['mode'], row['path'], int(row['size'])
        mode, name, size = key
        if (mode not in ('warm', 'fresh') or not 1 <= size <= 16384
                or (name != 'direct' and name not in TCP_PATHS)):
            raise ValueError(f'invalid latency path {key}')
        if not positive(row['p50_ns']) <= positive(row['p95_ns']) <= positive(row['p99_ns']):
            raise ValueError(f'invalid latency percentiles for {key}')
        groups.setdefault(key, []).append(row)

    print('| mode | path | bytes | metric | before µs | rill µs | mihomo µs | vs before | vs mihomo |')
    print('|---|---|---:|---|---:|---:|---:|---:|---:|')
    for (mode, name, size), samples in groups.items():
        if [(int(r['round']), r['binary']) for r in samples] != order:
            raise ValueError(f'{name} has missing, duplicate or out-of-order samples')
        for metric in ('p50', 'p95', 'p99'):
            current, peer, old = [
                median(float(r[metric + '_ns']) for r in samples if r['binary'] == k) / 1000
                for k in kernels
            ]
            print(f'| {mode} | {name} | {size} | {metric} | {old:.2f} | {current:.2f} | '
                  f'{peer:.2f} | {current / old - 1:+.1%} | {current / peer - 1:+.1%} |')


def summary(path, gaps=False, variant=None, check_leads=False):
    with path.open(newline='') as file:
        rows = list(csv.DictReader(file))
    if not rows:
        raise ValueError('empty results')
    if check_leads and (variant != 'before' or 'p50_ns' in rows[0]):
        raise ValueError('--check-leads requires --baseline with TCP throughput samples')
    if 'p50_ns' in rows[0]:
        if gaps or variant not in (None, 'before'):
            raise ValueError('latency samples require a three-way baseline comparison')
        latency_table(rows)
        return
    udp = 'payload_bytes' in rows[0]
    names = UDP_PATHS if udp else TCP_PATHS
    sizes = SIZES if udp else (None,)
    rounds = 1 + max(int(row['round']) for row in rows)
    if variant:
        if udp:
            raise ValueError('three-way comparisons require TCP timings')
        three_way(rows, rounds, variant, check_leads)
        return
    if rounds % 2 or len(rows) != rounds * len(names) * len(sizes) * 2:
        raise ValueError('incomplete or unbalanced rounds')
    expected = [(order, KERNELS[(order % 2) ^ i], size)
                for order in range(rounds) for i in range(2) for size in sizes]
    results = {}
    if udp:
        packets = {int(row['packets']) for row in rows}
        if len(packets) != 1 or min(packets) <= 0:
            raise ValueError('inconsistent UDP packet counts')
    for name in names:
        samples = [r for r in rows if r['path'] == name]
        if [(int(r['round']), r['binary'], int(r['payload_bytes']) if udp else None)
                for r in samples] != expected:
            raise ValueError(f'{name} has missing, duplicate or out-of-order samples')
        for row in samples:
            if udp:
                p50, p95 = positive(row['p50_us']), positive(row['p95_us'])
                if p50 > p95:
                    raise ValueError(f'{name} has P50 above P95')
                fields = {f"{row['payload_bytes']}B P50": p50, f"{row['payload_bytes']}B P95": p95}
            else:
                fields = {key[:-2]: 8 * count / positive(row[key]) / 1e9
                          for key, count in zip(DURATIONS, TRANSFER_BYTES)}
            for metric, value in fields.items():
                pair = results.setdefault(metric, {}).setdefault(name, ([], []))
                pair[KERNELS.index(row['binary'])].append(value)

    print(f'{len(names)} paths, {rounds} paired rounds, ' +
          ('round trip in us, lower is better' if udp else 'Gbit/s, higher is better'))
    if gaps:
        gap_table(results, udp, rounds)
        return
    print('| path | ' + ' | '.join(results) + ' |')
    print('|---|' + '---:|' * len(results))
    leads = dict.fromkeys(results, 0)
    for name in names:
        output = [name]
        for metric, values in results.items():
            a, b = map(median, values[name])
            leads[metric] += (a < b if udp else a > b)
            output.append(f'{a:.3f} / {b:.3f}')
        print('| ' + ' | '.join(output) + ' |')
    for metric, count in leads.items():
        print(f'{metric} rill ahead in {count}/{len(names)}')
    if not udp:
        print(f'TCP rill ahead in {sum(leads.values())}/{len(names) * len(results)}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv_file', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--gaps', action='store_true',
                      help='rank slower medians and count losses in the paired rounds')
    mode.add_argument('--baseline', action='store_const', const='before', dest='variant',
                      help='read three-way TCP timings including the earlier rill binary')
    mode.add_argument('--compare-workers', type=int, help='compare a worker count to both defaults')
    parser.add_argument('--check-leads', action='store_true',
                        help='fail if a TCP median previously ahead of mihomo loses its lead')
    args = parser.parse_args()
    if args.compare_workers is not None:
        if args.compare_workers < 1:
            parser.error('expected a positive worker count')
        args.variant = f'rill-workers-{args.compare_workers}'
    summary(args.csv_file, args.gaps, args.variant, args.check_leads)
