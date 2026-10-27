#!/usr/bin/env python3
"""Generate a commissioned-ABI exit guest with nonzero initial data at address0.

This is a completeness probe, not an independent ISA/reference implementation.
The non-X data segment is allowed by the commission and never accessed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--out', default='work/verify-growth/lead-control/initial-cell-zero')
parser.add_argument('--seed-hex', help='Exact public 32-byte seed for independent reruns')
args = parser.parse_args()
out = Path(args.out)
out.mkdir(parents=True, exist_ok=True)
code = struct.pack('<III', 0x00000513, 0x05d00893, 0x00000073)
ident = b'\x7fELF\x02\x01\x01' + bytes(9)
header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 243, 1,
                     0x10000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
ph_code = struct.pack('<IIQQQQQQ', 1, 5, 0x1000, 0x10000,
                      0x10000, len(code), len(code), 0x1000)
ph_data = struct.pack('<IIQQQQQQ', 1, 6, 0x2000, 0, 0, 8, 8, 0x1000)
elf = bytearray(0x2008)
elf[:64] = header
elf[64:120] = ph_code
elf[120:176] = ph_data
elf[0x1000:0x1000+len(code)] = code
elf[0x2000] = 1
(out/'guest.elf').write_bytes(elf)
(out/'guest.S').write_text('addi a0,zero,0\naddi a7,zero,93\necall\n# non-X PT_LOAD at address0 contains LE64(1)\n')
if args.seed_hex is not None:
    seed = bytes.fromhex(args.seed_hex)
    if len(seed) != 32:
        raise SystemExit('--seed-hex requires exactly32 bytes')
    (out/'seed.bin').write_bytes(seed)
elif not (out/'seed.bin').exists():
    (out/'seed.bin').write_bytes(os.urandom(32))
rows = []
commands = [
    ['target/release/rvrun', str(out/'guest.elf'), (out/'seed.bin').read_bytes().hex(), '--cycles', '4096'],
    ['target/release/magnetar-preprocess', '--program', str(out/'guest.elf'), '--vk', str(out/'vk.bin')],
    ['target/release/magnetar-prove', '--program', str(out/'guest.elf'), '--input', str(out/'seed.bin'),
     '--cycles', '4096', '--proof', str(out/'proof.bin'), '--public', str(out/'public.json')],
]
for index, command in enumerate(commands):
    result = subprocess.run(command, capture_output=True)
    (out/f'{index}.stdout').write_bytes(result.stdout)
    (out/f'{index}.stderr').write_bytes(result.stderr)
    rows.append({'argv':command, 'exit':result.returncode,
                 'stdout':result.stdout.decode(errors='replace'),
                 'stderr':result.stderr.decode(errors='replace')})
record = {'source':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
          'scope':'native internal interpreter/preprocess/prove completeness probe; reference-rv64i UNKNOWN',
          'elf_sha256':hashlib.sha256(elf).hexdigest(),
          'seed_sha256':hashlib.sha256((out/'seed.bin').read_bytes()).hexdigest(),
          'commands':rows}
(out/'receipt.json').write_text(json.dumps(record,indent=2)+'\n')
if rows[0]['exit'] == 0 and rows[1]['exit'] == 0 and rows[2]['exit'] != 0 and 'nonzero initial data at address 0..8' in rows[2]['stderr']:
    print('OBSERVED: native execution and preprocess succeed; valid initial cell0 data is unprovable')
else:
    print('UNEXPECTED: inspect receipt.json; no predetermined verdict credited')
    raise SystemExit(1)
