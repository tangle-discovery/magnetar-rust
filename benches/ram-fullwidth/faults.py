#!/usr/bin/env python3
"""Native fault controls for the full-width data-address source constraints.

The Rust memory_faults property checks the R1CS itself on self-consistent
invalid rows. This companion checks that the actual prover CLI reports the
same invalid executions and never writes a proof for them.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def elf(path, store, kind, value, high_bit=None):
    words = [((value & 4095) << 20) | (5 << 7) | 0x13]
    if high_bit is not None:
        words.append((high_bit << 20) | (5 << 15) | (1 << 12) | (5 << 7) | 0x13)
    words.append((5 << 15) | (kind << 12) | (0x23 if store else (6 << 7) | 3))
    words.extend([0x05d00893, 0x00000513, 0x73])
    code = b''.join(struct.pack('<I', w) for w in words)
    header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack('<HHIQQQIHHHHHH', 2, 243, 1, 0x10000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, 120, 0x10000, 0x10000, len(code), len(code), 1)
    path.write_bytes(header + ph + code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='target/ram-fault-controls')
    ap.add_argument('--bin-dir', default='target/release')
    args = ap.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    binary = Path(args.bin_dir).resolve() / 'magnetar-prove'
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(range(32)))
    cases = []
    for store in [False, True]:
        for bit in range(32, 64):
            cases.append((store, 0, 1, bit, 'DataAddressOutOfRange'))
        for kind in range(4 if store else 7):
            width = 1 << kind if store else [1, 2, 4, 8, 1, 2, 4][kind]
            if width > 1:
                cases.append((store, kind, 1, None, 'StoreMisaligned' if store else 'LoadMisaligned'))
    receipt = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
               'prover_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(), 'cases': []}
    for i, (store, kind, value, bit, expected) in enumerate(cases):
        program = out / f'fault-{i}.elf'
        elf(program, store, kind, value, bit)
        proof = out / f'proof-{i}.bin'
        public = out / f'public-{i}.json'
        # Prevent an earlier invocation's files from being mistaken for this run.
        proof.unlink(missing_ok=True)
        public.unlink(missing_ok=True)
        argv = list(map(str, [binary, '--program', program, '--input', seed, '--cycles', 4096,
                              '--proof', proof, '--public', public]))
        run = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=os.environ.copy())
        (out / f'fault-{i}.stdout').write_bytes(run.stdout)
        (out / f'fault-{i}.stderr').write_bytes(run.stderr)
        diagnostic = (run.stdout + run.stderr).decode(errors='replace')
        # protocol3 prints typed fault Debug names; Display text is also accepted.
        token = {'DataAddressOutOfRange': 'data address out of range',
                 'StoreMisaligned': 'store misaligned', 'LoadMisaligned': 'load misaligned'}[expected]
        assert run.returncode != 0 and not proof.exists(), (i, diagnostic)
        assert expected in diagnostic or token in diagnostic, (i, expected, diagnostic)
        receipt['cases'].append({'store': store, 'kind': kind, 'upper_bit': bit,
            'expected_fault': expected, 'argv': argv, 'rc': run.returncode,
            'elf_sha256': hashlib.sha256(program.read_bytes()).hexdigest()})
        (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    receipt['status'] = 'PASS'
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'NATIVE_MEMORY_FAULTS rejected={len(cases)} proof_files=0 upper_bits=32..63 widths=1,2,4,8')


if __name__ == '__main__':
    main()
