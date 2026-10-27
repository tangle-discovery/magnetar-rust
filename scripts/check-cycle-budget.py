#!/usr/bin/env python3
"""Native CLI scenarios for the retired-RV64I ceiling and virtual-row split.

Run from any directory. This writes real ELF64 RV64I fixtures, invokes the
Cargo binaries, and retains every command/result. It does not score speed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import time


def elf(words):
    code = b''.join(struct.pack('<I', word) for word in words)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 243, 1,
                         0x10000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack('<IIQQQQQQ', 1, 5, 0x100, 0x10000,
                          0x10000, len(code), len(code), 0x100)
    return header + segment + bytes(0x100 - len(header) - len(segment)) + code


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin', type=Path, default=root / 'target/release')
    parser.add_argument('--out', type=Path, default=root / 'work/root-cycle-budget/check')
    args = parser.parse_args()
    bins, out = args.bin.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(range(32)))
    results = []

    def run(name, argv, expected=0):
        start = time.monotonic()
        done = subprocess.run([str(x) for x in argv], cwd=out,
                              capture_output=True, timeout=120)
        row = dict(name=name, argv=[str(x) for x in argv],
                   elapsed_s=time.monotonic() - start, returncode=done.returncode,
                   expected_accept=expected == 0,
                   pass_=(done.returncode == 0) == (expected == 0))
        for stream in ('stdout', 'stderr'):
            (out / f'{name}.{stream}').write_bytes(getattr(done, stream))
        results.append(row)
        (out / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
        if not row['pass_']:
            raise AssertionError(f'{name}: exit {done.returncode}, expected {expected}')

    def prepare(name, words):
        program, vk = out / f'{name}.elf', out / f'{name}.vk'
        program.write_bytes(elf(words))
        run(f'{name}-preprocess', [bins / 'magnetar-preprocess', '--program', program,
                                  '--vk', vk])
        return program, vk

    def prove(name, program, n, expected=0):
        proof, public = out / f'{name}.proof', out / f'{name}.json'
        proof.unlink(missing_ok=True)
        public.unlink(missing_ok=True)
        run(name, [bins / 'magnetar-prove', '--program', program, '--input', seed,
                   '--cycles', n, '--proof', proof, '--public', public], expected)
        if expected and (proof.exists() or public.exists()):
            raise AssertionError(f'{name}: rejected execution emitted artifacts')
        return proof, public

    def verify(name, vk, proof, public, n, expected=0):
        # cwd contains only test artifacts; verifier argv never includes ELF.
        run(name, [bins / 'magnetar-verify', '--vk', vk, '--cycles', n,
                   '--proof', proof, '--public', public], expected)

    exit8, vk8 = prepare('exit8', [0x00000013] * 5 +
                        [0x00000513, 0x05d00893, 0x00000073])
    for n in (0, 1, 7):
        prove(f'exit8-prove-{n}', exit8, n, 1)
    proof, public = prove('exit8-prove-8', exit8, 8)
    assert struct.unpack_from('<I', proof.read_bytes(), 12)[0] == 8
    for n in (0, 1, 7, 8, 9, 1048576):
        verify(f'exit8-verify-{n}', vk8, proof, public, n, 1 if n < 8 else 0)
    larger, larger_public = prove('exit8-prove-9', exit8, 9)
    assert larger.read_bytes() == proof.read_bytes(), 'halted extension changed proof'
    assert larger_public.read_bytes() == public.read_bytes()
    forged = bytearray(proof.read_bytes())
    struct.pack_into('<I', forged, 12, 1)
    forged_path = out / 'forged-retired.proof'
    forged_path.write_bytes(forged)
    verify('forged-retired', vk8, forged_path, public, 1, 1)

    # SLL x5,x5,x6 expands to multiple virtual rows but retires once.
    expanded, vk_exp = prepare('expanded6', [0x00100293, 0x00200313,
                                           0x006292b3, 0x00000513,
                                           0x05d00893, 0x00000073])
    prove('expanded6-prove-5', expanded, 5, 1)
    pe, je = prove('expanded6-prove-6', expanded, 6)
    _, _, log_t, retired = struct.unpack_from('<4I', pe.read_bytes())
    assert retired == 6 and (1 << log_t) > 6
    verify('expanded6-verify-6', vk_exp, pe, je, 6)
    verify('expanded6-verify-5', vk_exp, pe, je, 5, 1)
    verify('cross-key', vk8, pe, je, 8, 1)
    modified = json.loads(je.read_text())
    modified['output'] = '00'
    wrong_output = out / 'wrong-output.json'
    wrong_output.write_text(json.dumps(modified))
    verify('wrong-output', vk_exp, pe, wrong_output, 6, 1)
    corrupt = bytearray(pe.read_bytes())
    corrupt[len(corrupt) // 2] ^= 1
    corrupt_path = out / 'corrupt.proof'
    corrupt_path.write_bytes(corrupt)
    verify('proof-byte-flip', vk_exp, corrupt_path, je, 6, 1)

    loop, _ = prepare('nonhalting', [0x0000006f])
    prove('nonhalting-prove-8', loop, 8, 1)
    hashes = {str(p.relative_to(out)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in out.iterdir() if p.suffix in ('.elf', '.proof', '.vk', '.bin')}
    receipt = dict(scope='native cycle-budget scenarios, not a speed benchmark',
                   source=subprocess.check_output(['git', '-C', str(root), 'rev-parse',
                                                   'HEAD'], text=True).strip(),
                   source_dirty=bool(subprocess.check_output(
                       ['git', '-C', str(root), 'diff', '--name-only'], text=True).strip()),
                   binary_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                  for p in bins.glob('magnetar-*') if p.is_file() and
                                  p.suffix == ''},
                   fixture_sha256=hashes, checks=len(results), pass_=True)
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'CYCLE_BUDGET_OK {len(results)} native scenarios')


if __name__ == '__main__':
    main()
