#!/usr/bin/env python3
"""Bind a completed route-d receipt to actual source, inputs and output bytes.

Recompute stage accounting independently of the route runner's printed verdict.
Required gaps and full-system security are not settled by these checks.
"""
import argparse
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT/'artifacts/prover-rate/d/profile'


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda: f.read(1024*1024), b''):
            h.update(b)
    return h.hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def main(no_overlap=False, host_continuity_unverified=False):
    frozen = read(OUT/'freeze.json')
    for name, expected in frozen['source_files'].items():
        assert sha(ROOT/name) == expected, 'source changed: ' + name
    # Build-tree identities are retained even if a later check regenerates a
    # disposable build file. Active evidence always uses the frozen copies.
    for name, expected in frozen['frozen_binaries'].items():
        assert sha(OUT/'frozen-bin'/name) == expected
    dest = OUT/'e20'
    native = dest/'native'
    meta, final, trace = read(native/'meta.json'), read(native/'final.json'), read(dest/'trace.json')
    assert meta['source'] == frozen['source_commit']
    assert meta['binary']['sha256'] == sha(OUT/'frozen-bin/magnetar-prove')
    for entry in meta['inputs']:
        logical = Path(entry['path']).relative_to(meta['cwd'])
        assert sha(ROOT/logical) == entry['sha256'], 'input changed'
    expected_program = Path('guests/scale/bin/fibonacci-scale.e20.elf')
    assert Path(meta['inputs'][0]['path']).relative_to(meta['cwd']) == expected_program
    assert trace['retired_rv64i'] == 732652
    assert trace['active_micro_rows'] + trace['halted_rows'] == 2**20
    assert trace['active_fraction'] == trace['active_micro_rows'] / 2**20
    data = (dest/'proof.bin').read_bytes()
    magic, version, log_t, retired = struct.unpack('<4sIII', data[:16])
    assert log_t == trace['log_t'] and retired == trace['retired_rv64i']
    public = read(dest/'public.json')
    assert public['output'] == trace['output'] and public['input'] == (OUT/'input.bin').read_bytes().hex()
    receipt = read(dest/'receipt.json')
    assert receipt['commands'][-2]['exit_code'] == 0
    for name, entry in receipt['files'].items():
        assert sha(dest/name) == entry['sha256']
    spec = importlib.util.spec_from_file_location('ruler', ROOT/'benches/prover-profile/reconcile_j.py')
    ruler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ruler)
    stages = ruler.reconcile(meta, final,
        [json.loads(x) for x in (native/'events.jsonl').read_text().splitlines()],
        [json.loads(x) for x in (native/'samples.jsonl').read_text().splitlines()], trace, frozen['source_commit'])
    assert math.isclose(sum(x['wall_s_arrival'] for x in stages['stages']), final['elapsed_s'])
    assert math.isclose(sum(x['cpu_s_sampled'] for x in stages['stages']), final['cpu_s'])
    assert 'PASS=14 FAIL=0 SKIP=0' in (OUT/'selfcheck.log').read_text()
    assert 'NATIVE_CURRENT_BINDING_PASS' in (OUT/'current-binding.log').read_text()
    # A fresh invocation repeats honest verification from a directory containing
    # only proof/key/public files, without passing the guest to the verifier.
    cmd = [str(OUT/'frozen-bin/magnetar-verify'), '--vk', 'vk.bin', '--cycles', '1048576',
           '--proof', 'proof.bin', '--public', 'public.json']
    with (dest/'verify-assessment.log').open('w') as f:
        p = subprocess.run(cmd, cwd=dest/'verify-inputs', stdout=f, stderr=subprocess.STDOUT)
    assert p.returncode == 0
    controls = []
    corrupt = bytearray(data)
    corrupt[len(corrupt)//2] ^= 1
    (dest/'modified-proof.bin').write_bytes(corrupt)
    wrong_output = dict(public)
    output = bytearray.fromhex(wrong_output['output'])
    output[0] ^= 1
    wrong_output['output'] = output.hex()
    (dest/'modified-public.json').write_text(json.dumps(wrong_output)+'\n')
    for label, proof, public_path, key, cycles in [
        ('modified-proof', dest/'modified-proof.bin', dest/'public.json', dest/'vk.bin', 1048576),
        ('modified-output', dest/'proof.bin', dest/'modified-public.json', dest/'vk.bin', 1048576),
        ('different-program-key', dest/'proof.bin', dest/'public.json', OUT/'gate/vk.bin', 1048576),
        ('different-request', dest/'proof.bin', dest/'public.json', dest/'vk.bin', 1048575),
    ]:
        probe = [str(OUT/'frozen-bin/magnetar-verify'), '--vk', str(key), '--cycles', str(cycles),
                 '--proof', str(proof), '--public', str(public_path)]
        with (dest/(label+'.log')).open('w') as f:
            rejected = subprocess.run(probe, cwd=dest/'verify-inputs', stdout=f, stderr=subprocess.STDOUT)
        assert rejected.returncode > 0, 'modified statement accepted: ' + label
        controls.append({'label': label, 'argv': probe, 'exit_code': rejected.returncode})
    limitations = ['single diagnostic; no warmup/median', '69.87% active; remaining rows halted',
            'sampled stage CPU/RSS; marker-arrival latency and nested clocks',
            'no multiplication counts or per-stage paper milliseconds',
            'required soundness gaps open; no normalization or promotion',
            '2^22 and matched historical growth validation remain UNKNOWN']
    if not no_overlap:
        limitations.append('selfcheck overlaps opening portion; small collector controls overlap VS')
    if host_continuity_unverified:
        limitations.append('baseline physical Sandbox/host continuity unverified; same quota does not establish matched hardware')
    result = {'status': 'SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID', 'security_bits_established': 0,
        'source': frozen['source_commit'], 'native_source': meta['source'],
        'binary_sha256': meta['binary']['sha256'], 'magic': magic.hex(), 'version': version,
        'trace': trace, 'cli_nominal_cycles_per_s': 2**20/final['elapsed_s'],
        'retired_instructions_per_s': retired/final['elapsed_s'],
        'proof_bytes': len(data), 'vk_bytes': (dest/'vk.bin').stat().st_size,
        'honest_verification': {'argv': cmd, 'exit_code': p.returncode},
        'matched_rejection_controls': controls,
        'stage_accounting': stages,
        'limitations': limitations}
    (dest/'assessment.json').write_text(json.dumps(result, indent=2, allow_nan=False)+'\n')
    print('SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--no-overlap', action='store_true')
    parser.add_argument('--host-continuity-unverified', action='store_true')
    args = parser.parse_args()
    OUT = args.out.resolve()
    try:
        main(args.no_overlap, args.host_continuity_unverified)
    except (OSError, ValueError, KeyError, AssertionError) as e:
        print('DIAGNOSTIC_UNKNOWN', str(e))
        sys.exit(2)
