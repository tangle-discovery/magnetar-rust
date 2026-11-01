#!/usr/bin/env python3
"""Consume an existing honest native proof; never launch an e20 prove."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
fixture = HERE / 'current-binding'
proof = (fixture / 'proof.bin').read_bytes()
verify = ROOT / 'target/release/magnetar-verify'
rows = []


def run(name, path, public=None, cycles=8192, vk=None, accept=False):
    argv = [str(verify), '--vk', str(vk or fixture / 'vk.bin'), '--cycles', str(cycles),
            '--proof', str(path), '--public', str(public or fixture / 'public.json')]
    p = subprocess.run(argv, capture_output=True)
    (HERE / (name + '.stderr')).write_bytes(p.stderr)
    assert (p.returncode == 0) == accept, (name, p.returncode, p.stderr)
    rows.append({'name': name, 'argv': argv, 'exit': p.returncode,
                 'stderr': p.stderr.decode(errors='replace')})


run('honest', fixture / 'proof.bin', accept=True)
offset = 16
names = ['VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic', 'CycleBudget']
sections = []
for name in names:
    length, = struct.unpack_from('<I', proof, offset)
    offset += 4
    assert length > 0 and offset + length <= len(proof)
    sections.append({'name': name, 'offset': offset, 'length': length})
    offset += length
assert offset == len(proof)
for row in sections:
    data = bytearray(proof)
    where = row['offset'] + (32 if row['name'] == 'Shout' else row['length'] // 2)
    data[where] ^= 1
    path = HERE / 'modified-section.bin'
    path.write_bytes(data)
    run('modified-' + row['name'], path)
run('changed-request', fixture / 'proof.bin', cycles=8193)
instance = json.loads((fixture / 'public.json').read_text())
for field in ['input', 'output']:
    changed = dict(instance)
    b = bytearray.fromhex(changed[field])
    assert b
    b[0] ^= 1
    changed[field] = b.hex()
    path = HERE / ('changed-' + field + '.json')
    path.write_text(json.dumps(changed))
    run('changed-' + field, fixture / 'proof.bin', public=path)
vk2 = HERE / 'other-vk.bin'
subprocess.run([str(ROOT / 'target/release/magnetar-preprocess'), '--program',
                str(ROOT / 'guests/hot-cell-increment.elf'), '--vk', str(vk2)],
               check=True, capture_output=True)
run('cross-key', fixture / 'proof.bin', vk=vk2)
report = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
          'proof_sha256': hashlib.sha256(proof).hexdigest(), 'sections': sections, 'commands': rows,
          'scope': 'native scenarios only; no NI theorem or OS access-denial jail'}
(HERE / 'native-rejections.json').write_text(json.dumps(report, indent=2) + '\n')
print('NATIVE_SHOUT_BINDINGS_PASS honest=1 rejected=' + str(len(rows) - 1))
