#!/usr/bin/env python3
"""Recompute the measured growth bar and verify the locally replayed controls."""
import hashlib
import argparse
import json
import math
from pathlib import Path
import socket
import statistics
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
WORKER = ROOT / 'artifacts/verify-growth/routea-repaired-j'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    pair = json.loads((WORKER / 'recovery/pair.json').read_text())
    controls = json.loads((HERE / 'repaired-independent-controls/controls.json').read_text())
    assert pair['status'] == controls['status'] == 'FINISHED'
    assert controls['verdict'] == 'PAIRED_NATIVE_CONTROLS_PASS'
    checked_sources = {}
    for name, expected in pair['hashes'].items():
        if name.startswith(('crates/', 'vendor/', '.cargo/', 'target/release/')) or name in ['Cargo.toml', 'Cargo.lock', 'magnetar.json']:
            assert digest(ROOT / name) == expected, name
            checked_sources[name] = expected
    assert len(checked_sources) > 10
    rungs, wall, cpu, rss, warm = [], {}, {}, {}, {}
    for k in [12, 20]:
        directory = WORKER / 'recovery' / f'e{k}'
        rung = next(r for r in pair['rungs'] if r['k'] == k)
        raw = (directory / 'proof.bin').read_bytes()
        magic, version, log_t, retired, frame_len, requested = struct.unpack_from('<4sIIIII', raw)
        assert (magic, version, log_t, frame_len, requested) == (b'MAGP', 1, k, 4, 1 << k)
        assert retired == rung['retired'] and digest(directory / 'proof.bin') == rung['hashes']['proof.bin']
        public = json.loads((directory / 'public.json').read_text())
        assert public['input'] == pair['input_hex']
        values = []
        for i in range(8):
            row = next(r for r in pair['commands'] if r['label'] == f'e{k}-verify-{i}')
            assert row['status'] == 'FINISHED' and row['exit'] == 0
            assert digest(WORKER / 'recovery' / row['log']) == row['log_sha256']
            assert all(math.isfinite(row[m]) and row[m] > 0 for m in ['wall_s', 'cpu_s', 'peak_rss_bytes'])
            if i:
                values.append(row)
        wall[k] = statistics.median(r['wall_s'] for r in values)
        cpu[k] = statistics.median(r['cpu_s'] for r in values)
        rss[k] = statistics.median(r['peak_rss_bytes'] for r in values)
        warm_values = []
        import re
        for i in range(3):
            row = next(r for r in pair['commands'] if r['label'] == f'e{k}-warm-{i}')
            log = WORKER / 'recovery' / row['log']
            assert row['status'] == 'FINISHED' and row['exit'] == 0 and digest(log) == row['log_sha256']
            runs = re.findall(r'\[verify-warm\] run (\d+)/8 ([0-9.]+) ms ACCEPT', log.read_text())
            assert [int(n) for n, _ in runs] == list(range(1, 9))
            warm_values.extend(float(ms) for n, ms in runs if int(n) > 1)
        assert len(warm_values) == 21 and all(math.isfinite(x) and x > 0 for x in warm_values)
        warm[k] = statistics.median(warm_values)
        rungs.append({'k': k, 'requested': requested, 'retired': retired, 'padded': 1 << log_t,
                      'proof_bytes': len(raw), 'hashes': rung['hashes']})
    for row in controls['commands']:
        assert row['status'] == 'FINISHED'
        assert row['exit'] == 0 if row['expected_exit'] == 0 else row['exit'] > 0
        assert digest(HERE / 'repaired-independent-controls' / row['log']) == row['log_sha256']
    assert len(controls['commands']) == 15
    assert (HERE / 'repaired-independent-capsule.log').read_text().strip() == 'CAPSULE_HASHES_AND_NATIVE_CONTROLS_PASS'
    ratios = {'wall': wall[20] / wall[12], 'warm': warm[20] / warm[12],
              'cpu': cpu[20] / cpu[12], 'rss': rss[20] / rss[12],
              'padded': 256, 'retired': rungs[1]['retired'] / rungs[0]['retired']}
    assert ratios['wall'] <= 8 and ratios['warm'] <= 8
    result = {'kind': 'evidence', 'verdict': 'INDEPENDENT_REPAIRED_PAIR_PASS',
              'scope': 'Measured frozen strict-budget source only; security/regime/theorem premises remain open.',
              'frozen_native_source': '464ca042f9626e9634f90935f566061d1c5c75d6',
              'worker_evidence_ref': 'a859fcc508d05d2bfbcafc20954c5dfd267a598d',
              'lead_commit_at_replay': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'measurement_host': pair['hostname'], 'independent_replay_host': socket.gethostname(),
              'ratios': ratios, 'rungs': rungs, 'median_wall_s': wall, 'median_cpu_s': cpu,
              'median_rss_bytes': rss, 'median_warm_ms': warm, 'checked_source_file_count': len(checked_sources),
              'native_binaries': {k: v for k, v in checked_sources.items() if k.startswith('target/release/')},
              'local_control_count': len(controls['commands']), 'capsule_native_replays': 4,
              'raw_worker_receipt_sha256': digest(WORKER / 'recovery/pair.json'),
              'local_control_receipt_sha256': digest(HERE / 'repaired-independent-controls/controls.json'),
              'seed': pair['input_hex'],
              'hardware': {k: pair[k] for k in ['cpu_max', 'memory_max', 'cpuset', 'affinity', 'rustc', 'cargo', 'environment']}}
    bounded = json.loads((WORKER / 'bounded-v2/bounded.json').read_text())
    result['proving_measurements'] = {
        '12': next(r for r in bounded['commands'] if r['label'] == 'e12-prove'),
        '20': next(r for r in pair['commands'] if r['label'] == 'e20-prove')}
    result['virtual_counts'] = {str(d['k']): d['virtual_unpadded_rows']
                               for d in json.loads((WORKER / 'final-assessment.json').read_text())['dimensions']}
    result['capsule'] = {'bytes': 2759596,
                         'sha256': '55ffe9f8f685ca40bdefd1c9d4d564df98cfde4a2aa237109af1adbc3f9b325c',
                         'index_page': 'pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence-index.json.md'}
    if args.out:
        assert not args.out.exists(), 'preserve earlier review; choose a fresh output path'
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + '\n')
    print('INDEPENDENT_REPAIRED_PAIR_PASS', json.dumps(ratios))


if __name__ == '__main__':
    main()
