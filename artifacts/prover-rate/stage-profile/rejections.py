#!/usr/bin/env python3
"""Independent honest/output check and native verifier rejection probes."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

d = Path(sys.argv[1]).resolve()
proof = (d/'proof.bin').read_bytes()
seed = (d/'seed.bin').read_bytes()
public = json.loads((d/'public.json').read_text())
assert proof[:4] == b'MAGP'
version, log_t, retired = struct.unpack_from('<III', proof, 4)
assert log_t == 20 and retired == 732652 and 1 << 19 < retired <= 1 << 20
assert len(seed) == 32 and public['input'] == seed.hex()
x, y = struct.unpack_from('<QQ', seed, 8)
for _ in range(146525):
    x, y = y, (x+y) & ((1 << 64)-1)
assert public['output'] == x.to_bytes(8, 'little').hex() == '7f511615282440b6'
verifier = str(d/'frozen-bin/magnetar-verify')
common = [verifier, '--vk', str(d/'vk.bin'), '--cycles', '1048576']
probe_dir = d/'probes'
probe_dir.mkdir(exist_ok=True)
receipts = []


def run(name, argv, expect):
    p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    (probe_dir/(name+'.stdout')).write_text(p.stdout)
    (probe_dir/(name+'.stderr')).write_text(p.stderr)
    receipts.append({'case': name, 'argv': argv, 'exit_code': p.returncode,
                     'expected': expect, 'stdout': p.stdout, 'stderr': p.stderr})
    assert (p.returncode == 0) == (expect == 'accept'), (name, p.returncode, p.stderr)
    print(name, 'ACCEPT' if p.returncode == 0 else 'REJECT')


def args(proofpath=d/'proof.bin', pubpath=d/'public.json'):
    return ['--proof', str(proofpath), '--public', str(pubpath)]


run('honest', common+args(), 'accept')
for off in [0, len(proof)//2, len(proof)-1]:
    b = bytearray(proof); b[off] ^= 1
    f = probe_dir/f'flip-{off}.bin'; f.write_bytes(b)
    run(f'flip-{off}', common+args(f), 'reject')
for field in ['output', 'input', 'program']:
    p = dict(public)
    b = bytearray.fromhex(p[field]); b[0] ^= 1; p[field] = b.hex()
    f = probe_dir/f'bad-{field}.json'; f.write_text(json.dumps(p)+'\n')
    run('wrong-'+field, common+args(pubpath=f), 'reject')
f = probe_dir/'truncated.bin'; f.write_bytes(proof[:-1])
run('truncated', common+args(f), 'reject')
pp = str(d/'frozen-bin/magnetar-preprocess')
cross = probe_dir/'other-vk.bin'
subprocess.run([pp, '--program', 'guests/hot-cell-increment.elf', '--vk', str(cross)], check=True)
run('cross-key', [verifier, '--vk', str(cross), '--cycles', '1048576']+args(), 'reject')
result = {'header': {'version': version, 'log2T': log_t, 'retired': retired},
          'independent_fibonacci_output': public['output'], 'iterations': 146525,
          'proof_sha256': hashlib.sha256(proof).hexdigest(), 'proof_bytes': len(proof),
          'receipts': receipts, 'verdict': 'honest accepted; 8 negative probes rejected'}
(d/'rejections.json').write_text(json.dumps(result, indent=2)+'\n')
print(result['verdict'])
