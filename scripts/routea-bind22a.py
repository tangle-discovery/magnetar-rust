#!/usr/bin/env python3
"""Bind historical Route A source and surviving evidence without inventing provenance."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git_bytes(ref, path):
    p = subprocess.run(['git', 'show', ref + ':' + path], cwd=ROOT, capture_output=True)
    return p.stdout if p.returncode == 0 else None


def main():
    out = Path(sys.argv[1])
    commits = {'rc3': '112c26573e242ca91f60ab1f885e1ca956c6faac',
               'rc4': '2adaf6dbf3970e26cab0708dea9020fa56364544',
               'current': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()}
    files = ['Cargo.toml', 'Cargo.lock', 'crates/mpcs/src/rs.rs',
             'crates/mpcs/src/evalarg.rs', 'crates/mpcs/src/commit.rs',
             'crates/mpcs/src/params.rs', 'crates/mprove/src/pcs.rs',
             'crates/mprove/src/c3.rs', 'crates/mprove/src/bin/magnetar-verify.rs',
             'guests/scale/src/fibonacci-scale/main.rs',
             'guests/scale/bin/fibonacci-scale.e12.elf',
             'guests/scale/bin/fibonacci-scale.e20.elf']
    rows = {}
    for name, ref in commits.items():
        rows[name] = {'commit': ref, 'files': {}}
        for path in files:
            raw = git_bytes(ref, path)
            rows[name]['files'][path] = {'present': raw is not None, 'sha256': digest(raw) if raw is not None else None}
        evalarg = git_bytes(ref, 'crates/mpcs/src/evalarg.rs').decode()
        match = re.search(r'fn lag_level_sum_tensor\(.*?\n}\n', evalarg, re.S)
        rows[name]['tensor_terminal_function_sha256'] = digest(match[0].encode()) if match else None
    current = rows['current']
    assert current['tensor_terminal_function_sha256'] == rows['rc4']['tensor_terminal_function_sha256']
    assert rows['rc3']['tensor_terminal_function_sha256'] is None
    artifacts = []
    for k in (12, 20):
        prefix = f'benches/verify-scale/fibonacci-scale/e{k}/'
        artifact = {'k': k, 'files': {}}
        for filename in ['proof.bin', 'vk.bin', 'seed.bin', 'public.json', 'prove.log', 'verify-timing.log']:
            path = prefix + filename
            raw = (ROOT / path).read_bytes()
            last = subprocess.check_output(['git', 'log', '-1', '--format=%H', '--', path], cwd=ROOT, text=True).strip()
            artifact['files'][filename] = {'sha256': digest(raw), 'bytes': len(raw), 'last_commit': last,
                                          'present_at_rc4': git_bytes(commits['rc4'], path) is not None}
            if filename == 'proof.bin':
                magic, version, log_t, retired = struct.unpack('<4sIII', raw[:16])
                artifact.update(magic=magic.decode(), version=version, log2_t=log_t, retired=retired)
            if filename == 'seed.bin':
                artifact['seed_hex'] = raw.hex()
        artifacts.append(artifact)
    report = {'kind': 'evidence', 'sources': rows, 'historical_artifacts': artifacts,
              'assessment': 'Historical rc4 and current contain the byte-identical tensor terminal function; rc3 lacks it. Full source differs, so this is a mechanism lineage check, not binary identity or a measured speedup.',
              'historical_binary_sha256': None, 'historical_precise_hardware_identity': None,
              'historical_build_argv_and_environment': 'NOT present in the surviving warm-ladder report; rung driver gives cargo release offline locked and MAGNETAR_THREADS=6, but exact artifact build receipt is absent.',
              'historical_binding_limit': 'Surviving e12/e20 proof artifacts were committed after rc4; they cannot be called exact-rc4 measurements. Historical report seed c8b59506... matches surviving artifacts. Current pair must use fresh proofs.',
              'regime_gate': 'Unsafe baseline only: actual field points, virtual-segment discharge, exact-one Shout, cycle-budget binding, and the full noninteractive theorem remain required gaps. No tuning or security certification here.'}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + '\n')
    print('BIND22A_MECHANISM_LINEAGE_PASS')
    print('HISTORICAL_EXACT_BINARY_HARDWARE_BINDING_UNKNOWN')


if __name__ == '__main__':
    main()
