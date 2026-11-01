#!/usr/bin/env python3
"""Independent process-wall ruler. Reads proof/header and OS observations as data.

No child-supplied verdict or reported timing is used for the growth decision.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def quota():
    return {name: Path('/sys/fs/cgroup', name).read_text().strip() for name in
            ['cpu.max', 'cpuset.cpus.effective', 'memory.max']}


def decide(rows, require_e20=True):
    if len(rows) < 2:
        raise ValueError('two endpoints required')
    for row in rows:
        k = row['exponent']
        if row['log2_t'] != k or not (2 ** (k - 1) < row['retired'] <= 2 ** k):
            raise ValueError('short or mismatched trace')
        if not (0 < row['vk_bytes'] <= 4096):
            raise ValueError('key cap')
        if len(row['measured_ms']) != 3 or any(
                not math.isfinite(x) or x <= 0 for x in row['measured_ms']):
            raise ValueError('missing or nonfinite timing')
        if row['returncodes'] != [0] * 4:
            raise ValueError('verification failure')
    for key in ['verifier_sha256', 'host_id', 'quota']:
        if any(r[key] != rows[0][key] for r in rows):
            raise ValueError('unmatched ' + key)
    ordered = sorted(rows, key=lambda r: r['exponent'])
    if require_e20 and [ordered[0]['exponent'], ordered[-1]['exponent']] != [12, 20]:
        raise ValueError('full 2^12..2^20 endpoints absent')
    ratio = statistics.median(ordered[-1]['measured_ms']) / statistics.median(ordered[0]['measured_ms'])
    return {'growth': ratio, 'within_8x': ratio <= 8,
            'scope': 'full e12/e20' if require_e20 else 'partial ladder only'}


def calibrate():
    r = {'exponent': 12, 'log2_t': 12, 'retired': 3141, 'vk_bytes': 155,
         'measured_ms': [10., 11., 12.], 'returncodes': [0]*4,
         'verifier_sha256': 'same', 'host_id': 'same', 'quota': {}}
    s = dict(r, exponent=20, log2_t=20, retired=732652, measured_ms=[20., 21., 22.])
    assert decide([r, s])['within_8x']
    sslow = dict(s, measured_ms=[100., 101., 102.])
    assert not decide([r, sslow])['within_8x']
    bad = [dict(s, measured_ms=[]), dict(s, measured_ms=[1., float('nan'), 2.]),
           dict(s, retired=40), dict(s, vk_bytes=4097), dict(s, returncodes=[0,0,1,0]),
           dict(s, verifier_sha256='changed'), dict(s, quota={'changed': True}),
           dict(s, host_id='foreign')]
    for x in bad:
        try:
            decide([r, x])
        except ValueError:
            continue
        raise AssertionError('degraded row accepted')
    try:
        decide([r])
    except ValueError:
        pass
    else:
        raise AssertionError('absent endpoint accepted')
    print('RULER_CALIBRATION_PASS good,slow,9 degraded controls')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--calibrate', action='store_true')
    ap.add_argument('--root', type=Path)
    ap.add_argument('--points', type=int, nargs='+', default=[12,14])
    args = ap.parse_args()
    if args.calibrate:
        calibrate(); return
    root = args.root.resolve()
    freeze = json.loads((root/'freeze.json').read_text())
    verifier = root/'bin/magnetar-verify'
    assert sha(verifier) == freeze['binaries']['magnetar-verify']['sha256']
    host_id = sha('/proc/sys/kernel/random/boot_id')
    rows = []
    for k in args.points:
        jail = root/f'e{k}/jail'
        b = (jail/'proof.bin').read_bytes()
        assert b[:4] == b'MAGP' and struct.unpack_from('<I', b, 4)[0] == 1
        lt, retired, length, requested = struct.unpack_from('<IIII', b, 8)
        assert length == 4 and requested == 2**k
        public = json.loads((jail/'public.json').read_text())
        assert public['input'] == freeze['seed_hex']
        assert public['program'] == freeze['elfs'][str(k)]['sha256']
        assert len((jail/'vk.bin').read_bytes()) <= 4096
        assert all(not p.name.endswith('.elf') for p in jail.iterdir())
        row = {'exponent': k, 'log2_t': lt, 'retired': retired,
               'occupancy': retired/(2**lt), 'vk_bytes': (jail/'vk.bin').stat().st_size,
               'proof_bytes': len(b), 'proof_sha256': sha(jail/'proof.bin'),
               'verifier_sha256': sha(verifier), 'host_id': host_id,
               'quota': quota(), 'measured_ms': [], 'returncodes': [], 'runs': []}
        for i in range(4):
            assert quota() == row['quota'] == freeze['quota']
            argv = [str(root/'bin/landlock'), str(jail), str(verifier), '--vk', str(jail/'vk.bin'),
                    '--cycles', str(2**k), '--proof', str(jail/'proof.bin'), '--public', str(jail/'public.json')]
            start = time.perf_counter_ns()
            with (root/f'e{k}/measure-{i}.log').open('w') as log:
                p = subprocess.run(argv, cwd=jail, stdout=log, stderr=subprocess.STDOUT)
            ms = (time.perf_counter_ns()-start)/1e6
            row['returncodes'].append(p.returncode)
            row['runs'].append({'argv': argv, 'wall_ms': ms, 'warmup': i == 0})
            if i: row['measured_ms'].append(ms)
            assert p.returncode == 0, (k,i,p.returncode)
        row['median_ms'] = statistics.median(row['measured_ms'])
        rows.append(row)
        (root/'measurement.partial.json').write_text(json.dumps(rows,indent=2)+'\n')
        print(json.dumps(row),flush=True)
    result = {'rows': rows, 'partial': decide(rows, require_e20=False)}
    try:
        result['full'] = decide(rows)
    except ValueError as e:
        result['full'] = {'status': 'UNKNOWN', 'reason': str(e)}
    (root/'measurement.json').write_text(json.dumps(result,indent=2)+'\n')
    print('SAMEBINARY_LADDER '+json.dumps({k:v for k,v in result.items() if k!='rows'}))


if __name__ == '__main__':
    main()
