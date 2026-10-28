#!/usr/bin/env python3
"""Validate native requested-allocation receipts and reject degraded capsules."""
import argparse
import copy
import json
from pathlib import Path


def validate(rows, counters):
    assert len(rows) == 68, 'incomplete stdout cases'
    assert len(counters) == 73, 'incomplete allocation counters'
    dual = [r for r in rows if r['kind'] == 'dual']
    assert len(dual) == 9
    assert {r['log_t'] for r in dual} == set(range(12, 21))
    for r in dual:
        assert r['a_rom'] == 6 and r['w_vars'] == 4096 and r['segments'] == 48
        assert r['nnz'] == [7454, 7336, 811, 68, 3138, 192]
    layouts = [r for r in rows if r['kind'] == 'layout']
    assert {(r['log_t'], r['lq']) for r in layouts} == {(t, q) for t in range(12, 21) for q in [0, 3, 12, 16, 20]}
    for r in layouts:
        n = 56 + r['lq']
        assert r['components'] == n
        assert r['one_attempt_intervals'] == n * (n - 1) // 2
        assert r['one_attempt_overlap_tests'] == n * (n - 1) // 2
    output = [r for r in rows if r['kind'] == 'q8']
    assert {(r['len'], r['pattern']) for r in output} == {(n, b) for n in [0, 8, 4095, 4096, 4097, 65536, 1048576] for b in [0, 255]}
    for r in output:
        padded = 1 << (max(1, r['len']) - 1).bit_length()
        counter = counters[f'q8_len{r["len"]}_pattern{r["pattern"]}']
        assert counter['allocation_calls'] == 3
        assert counter['requested_bytes'] == 264 * padded
        assert r['padded'] == padded
    for i, (calls, size) in enumerate([(0, 0), (0, 0), (0, 0), (1, 640), (2, 4320)]):
        c = counters[f'pubtab_{i}']
        assert c['allocation_calls'] == calls and c['requested_bytes'] == size
    return {'dual': len(dual), 'layouts': len(layouts), 'q8': len(output), 'public_shapes': 5}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stdout', type=Path, required=True)
    ap.add_argument('--stderr', type=Path, required=True)
    args = ap.parse_args()
    rows = [json.loads(line) for line in args.stdout.read_text().splitlines()]
    counters = {}
    for line in args.stderr.read_text().splitlines():
        if line.startswith('[public-layout-profile] {'):
            r = json.loads(line.split('] ', 1)[1]); assert r['stage'] not in counters
            counters[r['stage']] = r
    result = validate(rows, counters)
    degraded = []
    r = copy.deepcopy(rows); r.pop(); degraded.append((r, counters))
    c = copy.deepcopy(counters); c['q8_len1048576_pattern255']['requested_bytes'] -= 1; degraded.append((rows, c))
    c = copy.deepcopy(counters); c['pubtab_0']['allocation_calls'] = None; degraded.append((rows, c))
    for r, c in degraded:
        try: validate(r, c)
        except (AssertionError, KeyError, TypeError): continue
        raise AssertionError('degraded capsule accepted')
    print('PUBLIC_LAYOUT_COUNTS_PASS', json.dumps(result), 'negative_controls=3')


if __name__ == '__main__':
    main()
