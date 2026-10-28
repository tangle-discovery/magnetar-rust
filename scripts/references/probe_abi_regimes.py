#!/usr/bin/env python3
"""Compare real CLI behavior with the commission's cycle and RAM regimes.

This probe exits nonzero when a required behavior is missing. It creates legal
RV64I ELFs; the reference interpreter checks execution independently of proving.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/referee'))
from rvasm import asm, write_elf


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bins = ROOT / 'target/release'
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(32))
    def words(*insns):
        return b''.join(i.to_bytes(4, 'little') for i in insns)
    def emit():
        return [asm('addi', 'a1', 'zero', 8), asm('addi', 'a7', 'zero', 3), asm('ecall')]
    halt = [asm('addi', 'a0', 'zero', 0), asm('addi', 'a7', 'zero', 93), asm('ecall')]
    zero_code = words(asm('addi', 't0', 'zero', 1), asm('sd', 't0', 0, 'zero'),
                      asm('ld', 'a0', 0, 'zero'), *emit(), *halt)
    alias_code = words(asm('lui', 't0', 0x10000), asm('lui', 't1', 0x50000),
                       asm('addi', 't2', 'zero', 1), asm('sd', 't2', 0, 't0'),
                       asm('addi', 't2', 'zero', 2), asm('sd', 't2', 0, 't1'),
                       asm('ld', 'a0', 0, 't0'), *emit(),
                       asm('ld', 'a0', 0, 't1'), *emit(), *halt)
    cases = [('control', ROOT/'guests/fibonacci.elf', 4096, True, '0000000000000000'),
             ('cycle-ceiling', ROOT/'guests/fibonacci.elf', 1, False, None)]
    text_code = words(asm('lui', 't0', 0x10), asm('lwu', 'a0', 0, 't0'), *emit(), *halt)
    for name, code, expected in [('ram-cell-zero', zero_code, '0100000000000000'),
                                 ('ram-address-alias', alias_code, '01000000000000000200000000000000'),
                                 ('instruction-image-data', text_code,
                                  int.from_bytes(text_code[:4], 'little').to_bytes(8, 'little').hex())]:
        elf = out/(name+'.elf')
        write_elf(elf, [{'vaddr':0x10000, 'data':code, 'flags':5, 'align':1}], 0x10000)
        cases.append((name, elf, 64, True, expected))
    rows = []
    for name, elf, cycles, should_prove, expected in cases:
        work = out/name
        work.mkdir(exist_ok=True)
        commands = []
        def call(argv, label):
            argv = [str(x) for x in argv]
            p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=600)
            (work/(label+'.stdout')).write_text(p.stdout)
            (work/(label+'.stderr')).write_text(p.stderr)
            commands.append({'argv':argv, 'exit':p.returncode})
            return p
        ref = call([bins/'rvrun', elf, bytes(32).hex(), '--cycles', '10000'], 'reference')
        assert ref.returncode == 0, ref.stderr
        if expected is not None:
            assert ref.stdout.strip() == expected, (name, ref.stdout, expected)
        pp = call([bins/'magnetar-preprocess', '--program', elf, '--vk', work/'vk.bin'], 'preprocess')
        assert pp.returncode == 0, pp.stderr
        p = call([bins/'magnetar-prove', '--program', elf, '--input', seed, '--cycles', cycles,
                  '--proof', work/'proof.bin', '--public', work/'public.json'], 'prove')
        verified = None
        retired = None
        output_agrees = None
        proof_output = None
        if p.returncode == 0:
            retired = int.from_bytes((work/'proof.bin').read_bytes()[12:16], 'little')
            v = call([bins/'magnetar-verify', '--vk', work/'vk.bin', '--cycles', cycles,
                      '--proof', work/'proof.bin', '--public', work/'public.json'], 'verify')
            verified = v.returncode == 0
            public = json.loads((work/'public.json').read_text())
            proof_output = public['output']
            output_agrees = proof_output == ref.stdout.strip()
        passed = (p.returncode == 0 and verified and output_agrees) if should_prove else p.returncode != 0
        row = {'case':name, 'elf_sha256':hashlib.sha256(elf.read_bytes()).hexdigest(),
               'cycles_requested':cycles, 'retired_in_proof':retired,
               'reference_output':ref.stdout.strip(), 'expected_prove':should_prove,
               'prove_exit':p.returncode, 'verify_accepts':verified, 'contract_pass':passed,
               'proof_output':proof_output, 'output_matches_reference':output_agrees,
               'prove_error':p.stderr.strip(), 'commands':commands}
        rows.append(row)
        print(f"ABI_REGIME {name} contract_pass={passed} prove_exit={p.returncode} retired={retired}", flush=True)
    result = {'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
              'rows':rows, 'pass':all(r['contract_pass'] for r in rows)}
    (out/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    print('ABI_REGIME_PASS' if result['pass'] else 'ABI_REGIME_GAPS')
    return 0 if result['pass'] else 1


if __name__ == '__main__':
    sys.exit(main())
