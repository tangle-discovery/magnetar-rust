#!/usr/bin/env python3
"""Audit the raw ladder receipts, rejecting missing/degraded measurements.

This checks evidence integrity and occupancy, not cryptographic soundness.
Re-execute verify-native.py for fresh honest/rejection evidence.
"""
import argparse
import copy
import json
import math
from pathlib import Path
import statistics
import struct
from run import HERE, ROOT, sha, write


def assess(r):
    t = r['trace']
    point = r['point']
    assert point in [12, 14, 16, 18, 20]
    assert t['requested_cycles'] == t['T'] == 1 << point
    assert 0 < t['retired'] <= t['requested_cycles']
    assert t['active_rows'] > t['T'] // 2
    assert t['active_rows'] + t['halted_rows'] == t['T']
    assert t['active_fraction'] == t['active_rows'] / t['T']
    assert r['honest'] == 'ACCEPT' and r['rejection'] == 'REJECT_ALL_SIX'
    assert 0 < r['vk_bytes'] <= 4096 and r['proof_bytes'] > 1000
    for field in ['wall_seconds', 'cpu_seconds', 'maxrss_bytes']:
        number = r['median3'][field]
        assert isinstance(number, (int, float)) and math.isfinite(number) and number > 0
    assert len(r['warm_inprocess_ms']) == 4
    assert all(math.isfinite(x) and x > 0 for x in r['warm_inprocess_ms'])
    assert r['warm_inprocess_median3_ms'] == statistics.median(r['warm_inprocess_ms'][1:])
    assert 'Landlock' in r['program_absence']
    assert r['hashes'] and r['source_commit']


def audit(folder, k):
    rung = folder / f'e{k}'
    directory = rung / 'native'
    r = json.loads((directory / 'result.json').read_text())
    assess(r)
    for path, expected in r['hashes'].items():
        assert sha(ROOT / path) == expected, ('hash mismatch', path)
    public = json.loads((rung / 'public.json').read_text())
    assert public['input'] == (folder / 'seed.bin').read_bytes().hex()
    assert public['program'] == sha(ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf')
    assert public['output'] == r['trace']['output_hex']
    assert r['proof_bytes'] == (rung / 'proof.bin').stat().st_size
    assert r['vk_bytes'] == (rung / 'vk.bin').stat().st_size
    proof = (rung / 'proof.bin').read_bytes()
    assert proof[:4] == b'MAGP'
    version, log_t, retired, codec, requested = struct.unpack_from('<5I', proof, 4)
    assert version == 1 and codec == 4
    assert (log_t, retired, requested) == (k, r['trace']['retired'], 1 << k)
    r['committed_proof_header'] = dict(magic='MAGP', version=version, log_t=log_t,
        T=1 << log_t, retired=retired, codec=codec, requested_cycles=requested)
    trials = []
    names = ['honest-warmup', 'honest-trial-1', 'honest-trial-2', 'honest-trial-3', 'honest-inprocess']
    names += ['reject-proof', 'reject-program', 'reject-input', 'reject-output', 'reject-key', 'reject-request']
    for name in names:
        command = json.loads((directory / (name + '.json')).read_text())
        log = (directory / (name + '.log')).read_text()
        assert 'LANDLOCK_ABI=4; guest=EACCES; source=EACCES' in log
        assert (command['exit'] == 0 and 'ACCEPT' in log) if name.startswith('honest') else (command['exit'] > 0 and 'REJECT' in log)
        argv = command['argv']
        assert argv[0] == str(folder / 'jail-native')
        assert '--program' not in argv and '--input' not in argv
        assert argv[argv.index('--cycles') + 1] == str((1 << k) + (name == 'reject-request'))
        if name.startswith('honest-trial'):
            trials.append(command)
    for field in r['median3']:
        assert r['median3'][field] == statistics.median(t[field] for t in trials)
    independent = json.loads((folder / 'independent.json').read_text())
    independent_row = next(row for row in independent['rows'] if row['point'] == k)
    assert independent_row['pass_'] and independent_row['retired'] == r['trace']['retired']
    assert independent_row['output_hex'] == public['output'] == independent_row['expected_hex']
    assert independent_row['qemu_log_sha256'] == sha(rung / 'qemu.jsonl')
    return r


def canaries(good):
    cases = []
    for field in ['wall_seconds', 'cpu_seconds', 'maxrss_bytes']:
        for value in [None, '', float('nan'), 0]:
            bad = copy.deepcopy(good)
            bad['median3'][field] = value
            cases.append(bad)
    for field in ['honest', 'rejection', 'hashes']:
        bad = copy.deepcopy(good)
        del bad[field]
        cases.append(bad)
    bad = copy.deepcopy(good)
    bad['trace'].update(active_rows=20, halted_rows=(1 << bad['point']) - 20,
                        active_fraction=20 / (1 << bad['point']))
    cases.append(bad)
    for bad in cases:
        try:
            assess(bad)
        except (AssertionError, KeyError, TypeError, ValueError):
            continue
        raise AssertionError('degraded canary accepted')
    return len(cases)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, default=HERE)
    p.add_argument('--points', type=int, nargs='+', default=[12, 14, 16, 18, 20])
    a = p.parse_args()
    folder = a.out.resolve()
    rows = [audit(folder, k) for k in a.points]
    degraded = canaries(rows[0])
    result = dict(status='CHECKED_PARTIAL', points=a.points, degraded_controls_rejected=degraded,
        rungs=rows, source_manifest_sha256=sha(HERE / 'source-manifest.json'),
        exact_256x_active_growth='UNKNOWN', full_system_soundness='UNKNOWN; root owns required gaps')
    if a.points == [12, 14, 16, 18, 20]:
        first, last = rows[0], rows[-1]
        growth = {f: last['median3'][f] / first['median3'][f] for f in first['median3']}
        growth.update(T=last['trace']['T'] / first['trace']['T'],
            active_rows=last['trace']['active_rows'] / first['trace']['active_rows'],
            retired=last['trace']['retired'] / first['trace']['retired'],
            warm_inprocess_wall=last['warm_inprocess_median3_ms'] / first['warm_inprocess_median3_ms'])
        byte_growth = [b['proof_bytes'] / a['proof_bytes'] for a,b in zip(rows, rows[1:])]
        assert growth['T'] == 256 and growth['wall_seconds'] <= 8
        assert all(x <= 2 for x in byte_growth)
        result.update(status='CHECKED_BUCKET_LADDER', growth=growth, proof_growth_per_4x_T=byte_growth)
        if growth['active_rows'] == 256:
            result['exact_256x_active_growth'] = 'CHECKED'
    write(folder / 'checked.json', result)
    print(f'RECEIPT_AUDIT_PASS rungs={len(rows)} degraded_rejected={degraded} status={result["status"]}')


if __name__ == '__main__':
    main()
