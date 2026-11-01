#!/usr/bin/env python3
"""Independently recheck the archived pre-terminal 2^20 diagnostic.

Historical source is checked against immutable Git blobs, never against a newer
working tree. Timing is reconciled from raw samples; it is not remeasured here.
"""
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'artifacts/prover-rate/d/profile'
OUT = ROOT / 'artifacts/root-d/profile-recheck'


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    frozen = read(PROFILE / 'freeze.json')
    source = frozen['source_commit']
    names = list(frozen['source_files'])
    objects = subprocess.run(['git', 'cat-file', '--batch'], cwd=ROOT,
        input=''.join(source + ':' + name + '\n' for name in names).encode(),
        capture_output=True, check=True).stdout
    offset = 0
    for name in names:
        end = objects.index(b'\n', offset)
        header = objects[offset:end].split()
        assert len(header) == 3 and header[1] == b'blob', name
        length = int(header[2])
        blob = objects[end + 1:end + 1 + length]
        assert hashlib.sha256(blob).hexdigest() == frozen['source_files'][name], name
        offset = end + 2 + length
    assert offset == len(objects)
    subprocess.run(['git', 'diff', '--exit-code', source,
        'fcb98c5541c7782a44e5a4944f538a75579559dd', '--',
        'crates', 'Cargo.toml', 'Cargo.lock', '.cargo', 'vendor'], cwd=ROOT, check=True)
    for name, expected in frozen['frozen_binaries'].items():
        assert digest(PROFILE / 'frozen-bin' / name) == expected
    baseline = read(ROOT / 'artifacts/root-d/baseline/gates-receipt.json')
    # The earlier root build was independent of the worker's frozen build.
    baseline_text = json.dumps(baseline)
    assert frozen['frozen_binaries']['magnetar-prove'] in baseline_text
    dest = PROFILE / 'e20'
    meta = read(dest / 'native/meta.json')
    final = read(dest / 'native/final.json')
    trace = read(dest / 'trace.json')
    probe = subprocess.run([str(PROFILE / 'frozen-bin/trace-receipt'),
        str(ROOT / 'guests/scale/bin/fibonacci-scale.e20.elf'),
        str(PROFILE / 'input.bin'), '1048576'], capture_output=True, text=True, check=True)
    (OUT / 'trace-work.txt').write_text(probe.stdout + probe.stderr)
    assert json.loads(probe.stdout.splitlines()[0]) == trace
    assert meta['source'] == source
    assert meta['binary']['sha256'] == frozen['frozen_binaries']['magnetar-prove']
    for item in meta['inputs']:
        path = ROOT / Path(item['path']).relative_to(meta['cwd'])
        assert digest(path) == item['sha256']
    receipt = read(dest / 'receipt.json')
    for name, item in receipt['files'].items():
        assert digest(dest / name) == item['sha256']
    _, _, log_t, retired = struct.unpack('<4sIII', (dest / 'proof.bin').read_bytes()[:16])
    assert log_t == trace['log_t'] and retired == trace['retired_rv64i']
    spec = importlib.util.spec_from_file_location('reconciler', ROOT / 'benches/prover-profile/reconcile_j.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stages = module.reconcile(meta, final,
        [json.loads(s) for s in (dest / 'native/events.jsonl').read_text().splitlines()],
        [json.loads(s) for s in (dest / 'native/samples.jsonl').read_text().splitlines()], trace, source)
    assert math.isclose(sum(s['wall_s_arrival'] for s in stages['stages']), final['elapsed_s'])
    assert math.isclose(sum(s['cpu_s_sampled'] for s in stages['stages']), final['cpu_s'])
    assert stages == read(dest / 'stages.json')
    verify_dir = OUT / 'verify-inputs'
    verify_dir.mkdir(exist_ok=True)
    for name in ('vk.bin', 'proof.bin', 'public.json'):
        shutil.copyfile(dest / name, verify_dir / name)
    checks = []
    cases = [('honest', 'proof.bin', 'public.json', 'vk.bin', 1048576, True),
        ('modified-proof', str(dest / 'modified-proof.bin'), 'public.json', 'vk.bin', 1048576, False),
        ('modified-output', 'proof.bin', str(dest / 'modified-public.json'), 'vk.bin', 1048576, False),
        ('different-key', 'proof.bin', 'public.json', str(PROFILE / 'gate/vk.bin'), 1048576, False),
        ('different-request', 'proof.bin', 'public.json', 'vk.bin', 1048575, False)]
    for label, proof, public, key, cycles, honest in cases:
        argv = [str(PROFILE / 'frozen-bin/magnetar-verify'), '--vk', key,
            '--cycles', str(cycles), '--proof', proof, '--public', public]
        with (OUT / (label + '.log')).open('w') as log:
            result = subprocess.run(argv, cwd=verify_dir, stdout=log, stderr=subprocess.STDOUT)
        assert result.returncode == 0 if honest else result.returncode > 0
        checks.append({'label': label, 'argv': argv, 'exit': result.returncode})
    result = {'status': 'HISTORICAL_PROFILE_RECHECK_PASS', 'source': source,
        'root_review_source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'historical_source_blobs_checked': len(names), 'independent_root_build_hash_matches': True,
        'independently_reexecuted_trace': trace,
        'original_profile_host': meta['hostname'], 'recheck_host': subprocess.check_output(['hostname'], text=True).strip(),
        'native_checks': checks, 'stage_accounting': stages,
        'limits': ['Pre-terminal source; not a current repaired-source performance measurement.',
            'Timing/RSS are reconciled from worker receipts, not independently remeasured.',
            'Single run, overlapped controls, partial active occupancy, sampled per-stage CPU/RSS.',
            'Program-free working directory is not an OS access-denial jail.',
            'Established full-system security remains 0; required construction and theorem gaps remain.']}
    (OUT / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')
    print(result['status'])


if __name__ == '__main__':
    main()
