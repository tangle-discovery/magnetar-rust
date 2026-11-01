#!/usr/bin/env python3
"""Validate native gate evidence and its negative controls; not a proof verifier."""
import argparse
import copy
import json
import math
from pathlib import Path


def read_json(path):
    text = Path(path).read_text()
    if path.endswith('.md'):
        text = text.split('```', 2)[1]
    return json.loads(text)


def validate(r):
    assert r['status'] == 'PASS' and r['dirty'] is False
    assert len(r['source']) == 40
    assert len(bytes.fromhex(r['seed_hex'])) == 32
    assert r['byte_addresses'] == [0] + [1 << bit for bit in range(3, 32)] + [0xfffffff8]
    assert r['host'] and r['cpu'] and r['compiler']
    for name in ['proof_sha256', 'vk_sha256', 'public_sha256', 'program_sha256', 'seed_sha256']:
        assert len(bytes.fromhex(r[name])) == 32
    assert len(r['binaries']) == 3
    assert all(len(bytes.fromhex(v)) == 32 for v in r['binaries'].values())
    assert type(r['proof_bytes']) is int and r['proof_bytes'] > 0
    assert type(r['vk_bytes']) is int and 0 < r['vk_bytes'] <= 4096
    cases = {'preprocess': True, 'prove': True, 'honest': True, 'other-preprocess': True,
             **{'proof-flip-' + str(i): False for i in range(4)},
             'changed-output': False, 'changed-input': False, 'changed-key': False,
             'changed-request': False}
    assert len(r['runs']) == len(cases)
    rows = {x['name']: x for x in r['runs']}
    assert set(rows) == set(cases)
    for name, accept in cases.items():
        row = rows[name]
        assert type(row['rc']) is int and (row['rc'] == 0) == accept
        assert row['expected_accept'] is accept
        assert math.isfinite(row['elapsed_s']) and row['elapsed_s'] > 0
        assert row['argv'] and row['argv'][0].endswith(('magnetar-preprocess', 'magnetar-prove', 'magnetar-verify'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('receipt')
    args = ap.parse_args()
    r = read_json(args.receipt)
    validate(r)
    degraded = []
    for field, bad in [('source', ''), ('status', 'UNKNOWN'), ('dirty', True), ('byte_addresses', [0]), ('runs', [])]:
        row = copy.deepcopy(r)
        row[field] = bad
        degraded.append(row)
    for name in ['prove', 'honest', 'changed-input', 'changed-output', 'changed-key', 'changed-request']:
        row = copy.deepcopy(r)
        run = next(x for x in row['runs'] if x['name'] == name)
        run['rc'] = 1 if run['expected_accept'] else 0
        degraded.append(row)
    for row in degraded:
        try:
            validate(row)
        except (AssertionError, ValueError, KeyError):
            continue
        raise AssertionError('degraded receipt passed')
    print('RAM_RECEIPT PASS; native cases=12; degraded evidence controls=11 rejected; security=conditional; CPU_us_per_cycle=UNKNOWN')


if __name__ == '__main__':
    main()
