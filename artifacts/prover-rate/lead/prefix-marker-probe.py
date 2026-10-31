#!/usr/bin/env python3
"""Native early-binding phase probe; source-order review remains required."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

a = argparse.ArgumentParser()
a.add_argument('--bundle', default='artifacts/prover-rate/stage-profile')
a.add_argument('--verifier')
a.add_argument('--out', default='artifacts/prover-rate/lead/prefix-baseline')
args = a.parse_args()
d, out = Path(args.bundle).resolve(), Path(args.out).resolve()
out.mkdir(parents=True, exist_ok=True)
verifier = Path(args.verifier).resolve() if args.verifier else d/'frozen-bin/magnetar-verify'
proof = (d/'proof.bin').read_bytes()
vk = (d/'vk.bin').read_bytes()
public = json.loads((d/'public.json').read_text())
assert proof[:4] == b'MAGP' and len(vk) == 155
version, log_t, retired = struct.unpack_from('<III', proof, 4)
pos, sections = 16, []
while pos < len(proof):
    n, = struct.unpack_from('<I', proof, pos)
    pos += 4
    assert pos+n <= len(proof)
    sections.append((pos, n))
    pos += n
assert pos == len(proof) and len(sections) == 10 and sections[-1][1] >= 32
cases = [('honest', proof, vk, public)]
b = bytearray(proof); b[sections[-1][0]] ^= 1
cases.append(('mosaic-root', bytes(b), vk, public))
b = bytearray(proof); struct.pack_into('<I', b, 12, retired ^ 1)
assert (retired ^ 1) <= 1 << log_t
cases.append(('header-retired', bytes(b), vk, public))
for field in ['output', 'input']:
    p = dict(public)
    b = bytearray.fromhex(p[field])
    if b:
        b[0] ^= 1
    else:
        b.append(0)
    p[field] = b.hex()
    cases.append(('public-'+field, proof, vk, p))
b = bytearray(vk); b[11] ^= 1
p = dict(public); p['program'] = bytes(b[11:43]).hex()
cases.append(('coordinated-key-identity', proof, bytes(b), p))
b = bytearray(vk); b[43] ^= 1
cases.append(('vk-rom-root', proof, bytes(b), public))
receipts = []
env = dict(os.environ, MAGNETAR_TIMING='1')
for name, proof_bytes, key_bytes, pub in cases:
    pf, kf, jf = out/(name+'.bin'), out/(name+'.vk'), out/(name+'.json')
    pf.write_bytes(proof_bytes); kf.write_bytes(key_bytes)
    jf.write_text(json.dumps(pub)+'\n')
    argv = [str(verifier), '--vk', str(kf), '--cycles', str(1 << log_t),
            '--proof', str(pf), '--public', str(jf)]
    r = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
    (out/(name+'.stderr')).write_text(r.stderr)
    (out/(name+'.stdout')).write_text(r.stdout)
    completed_vs = any('v_verify_vs' in line for line in r.stderr.splitlines())
    matched = r.returncode == 0 and completed_vs if name == 'honest' else r.returncode != 0 and not completed_vs
    receipts.append({'case': name, 'argv': argv, 'exit': r.returncode,
                     'observed_completed_vs_marker': completed_vs,
                     'matches_early_phase_requirement': matched, 'stderr': r.stderr})
    print(f'{name}: exit={r.returncode} completed_vs_marker={completed_vs} early_phase={matched}')
passed = all(r['matches_early_phase_requirement'] for r in receipts)
report = {'kind': 'evidence', 'version': version, 'log_t': log_t, 'retired': retired,
          'hashes': {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in [verifier, d/'proof.bin', d/'vk.bin', d/'public.json']},
          'receipts': receipts, 'marker_check_passed': passed,
          'limits': ['Finite native probes, not a soundness theorem',
                     'Marker placement must be independently checked in exact source',
                     'Coordinated key mutation is not honest KeyGen for a new program',
                     'No OS program-absence jail or timing comparison is claimed']}
(out/'report.json').write_text(json.dumps(report, indent=2)+'\n')
print('PREFIX_MARKER_CHECK_PASS' if passed else 'EARLY_BINDING_GAP_OBSERVED')
sys.exit(0 if passed else 1)
