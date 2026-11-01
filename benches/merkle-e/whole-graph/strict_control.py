#!/usr/bin/env python3
"""An unchanged 108-instruction Fibonacci guest proves at the fixed4096 request."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'artifacts/reference-rv64i/corrected'),
                str(ROOT / 'artifacts/reference-rv64i/frozen'),
                str(ROOT / 'artifacts/reference-rv64i')]
from rvref import VM
from qemu_abi import elf

folder = Path(__file__).resolve().parent / 'under4096'
folder.mkdir(exist_ok=True)
seed = bytes(32)
(folder / 'input.bin').write_bytes(seed)
program = ROOT / 'guests/fibonacci.elf'
_, entry, segments = elf(program)
vm = VM(segments, entry, max_cycles=4096)
if vm.run(seed) != bytes(8) or vm.cycles != 108:
    raise ValueError('independent RV64I under-budget control failed')
rows = []


def run(label, argv, expected_exit):
    cmd = [str(ROOT / 'target/release' / argv[0])] + argv[1:]
    r = subprocess.run(cmd, cwd=folder, text=True, capture_output=True, timeout=120)
    rows.append(dict(label=label, command=cmd, returncode=r.returncode,
                     stdout=r.stdout, stderr=r.stderr, expected_exit=expected_exit))
    if r.returncode != expected_exit:
        raise ValueError(f'{label}: exit {r.returncode}, expected {expected_exit}')


run('preprocess', ['magnetar-preprocess', '--program', str(program), '--vk', 'vk.bin'], 0)
run('prove4096', ['magnetar-prove', '--program', str(program), '--input', 'input.bin',
                 '--cycles', '4096', '--proof', 'proof.bin', '--public', 'public.json'], 0)
public = json.loads((folder / 'public.json').read_text())
if public['input'] != seed.hex() or public['output'] != bytes(8).hex():
    raise ValueError('under-budget public data differs from independent output')
run('honest4096', ['magnetar-verify', '--vk', 'vk.bin', '--cycles', '4096',
                  '--proof', 'proof.bin', '--public', 'public.json'], 0)
run('wrong-request4095', ['magnetar-verify', '--vk', 'vk.bin', '--cycles', '4095',
                        '--proof', 'proof.bin', '--public', 'public.json'], 1)
report = dict(guest='fibonacci', retired=vm.cycles, requested=4096,
              source_sha256=hashlib.sha256((ROOT/'guests/src/fibonacci/main.rs').read_bytes()).hexdigest(),
              elf_sha256=hashlib.sha256(program.read_bytes()).hexdigest(),
              input_sha256=hashlib.sha256(seed).hexdigest(),
              proof_sha256=hashlib.sha256((folder/'proof.bin').read_bytes()).hexdigest(),
              proof_bytes=(folder/'proof.bin').stat().st_size, rows=rows,
              scope='Strict4096 harness control only. Merkle remains above4096.')
(folder / 'control.json').write_text(json.dumps(report, indent=2)+'\n')
print('STRICT4096_CONTROL_PASS retired=108 requested=4096 wrong_request_rejected=True')
