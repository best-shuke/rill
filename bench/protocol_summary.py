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


def three_way(rows, rounds, variant):
    """Accept a subset of TCP paths, each with every ordering equally represented."""
    kernels = (*KERNELS, variant)
    orders = list(permutations(kernels))
    if rounds <= 0 or rounds % len(orders):
        raise ValueError('expected a positive multiple of six rounds')
    expected = [(r, k) for r in range(rounds) for k in orders[r % len(orders)]]
    reference, candidate = ('before', 'rill') if variant == 'before' else ('rill', variant)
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
            print(f'| {name} | {key[:-2]} | {old:.3f} | {a:.3f} | {b:.3f} | '
                  f'{a / old - 1:+.1%} | {a / b - 1:+.1%} | {wins}/{rounds} |')


def summary(path, gaps=False, variant=None):
    with path.open(newline='') as file:
        rows = list(csv.DictReader(file))
    if not rows:
        raise ValueError('empty results')
    udp = 'payload_bytes' in rows[0]
    names = UDP_PATHS if udp else TCP_PATHS
    sizes = SIZES if udp else (None,)
    rounds = 1 + max(int(row['round']) for row in rows)
    if variant:
        if udp:
            raise ValueError('three-way comparisons require TCP timings')
        three_way(rows, rounds, variant)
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
    args = parser.parse_args()
    if args.compare_workers is not None:
        if args.compare_workers < 1:
            parser.error('expected a positive worker count')
        args.variant = f'rill-workers-{args.compare_workers}'
    summary(args.csv_file, args.gaps, args.variant)
