#!/usr/bin/env python3
"""Native fixture generation with an independent wrapping-Fibonacci output check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

a = argparse.ArgumentParser(description=__doc__)
a.add_argument('--out', type=Path, required=True)
a.add_argument('--bin-dir', type=Path, default=Path('target/release'))
a.add_argument('--source-ref', required=True)
args = a.parse_args()
if args.out.exists():
    a.error('output must be fresh')
args.out.mkdir(parents=True)
out = args.out.resolve()
source = subprocess.check_output(['git', 'rev-parse', args.source_ref+'^{commit}'], text=True).strip()
subprocess.run(['git', 'diff', '--exit-code', source, '--', 'crates', 'Cargo.toml', 'Cargo.lock',
                'vendor', '.cargo'], check=True)
seed = hashlib.sha256(b'magnetar-m3-c3-early-v1 independent native Fibonacci fixture v1').digest()
(out/'seed.bin').write_bytes(seed)
program = Path('guests/bin/fibonacci.elf').resolve()
bindir = args.bin_dir.resolve()
env = dict(os.environ)
env['MAGNETAR_TIMING'] = '1'
env.pop('MAGNETAR_VERIFY_REPEAT', None)
commands = [
    [str(bindir/'magnetar-preprocess'), '--program', str(program), '--vk', str(out/'vk.bin')],
    [str(bindir/'magnetar-prove'), '--program', str(program), '--input', str(out/'seed.bin'),
     '--cycles', '4096', '--proof', str(out/'proof.bin'), '--public', str(out/'public.json')],
    [str(bindir/'magnetar-verify'), '--vk', str(out/'vk.bin'), '--cycles', '4096',
     '--proof', str(out/'proof.bin'), '--public', str(out/'public.json')],
]
receipts = []
for i, cmd in enumerate(commands):
    t0 = time.monotonic_ns()
    p = subprocess.run(cmd, env=env, capture_output=True, text=True)
    receipt = dict(argv=cmd, exit=p.returncode, elapsed_ns=time.monotonic_ns()-t0,
                   stderr=p.stderr, stdout=p.stdout)
    receipts.append(receipt)
    (out/('command-%d.json' % i)).write_text(json.dumps(receipt, indent=2)+'\n')
    if p.returncode != 0:
        raise ValueError('native command failed; receipt '+str(i))
public = json.loads((out/'public.json').read_text())
aa, bb, cc, dd = (int.from_bytes(seed[i:i+8], 'little') for i in range(0, 32, 8))
x, y = bb, cc
for _ in range(16+(aa & 31)):
    x, y = y, (x+y) & ((1 << 64)-1)
expected = x.to_bytes(8, 'little').hex()
if public['output'] != expected or public['input'] != seed.hex():
    raise ValueError('independent ABI result mismatch')
files = dict()
for path in [program, out/'seed.bin', out/'proof.bin', out/'vk.bin', out/'public.json'] + [bindir/c for c in ('magnetar-preprocess', 'magnetar-prove', 'magnetar-verify')]:
    data = path.read_bytes()
    files[str(path)] = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
report = dict(source_commit=source, actual_checkout=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
              expected_output=expected, input_seed_hex=seed.hex(), files=files, commands=receipts,
              scope='Honest native scenario; not root hidden acceptance or a profiling run')
(out/'honest-report.json').write_text(json.dumps(report, indent=2)+'\n')
print('NATIVE_HONEST_FIBONACCI_ACCEPTED '+expected)
