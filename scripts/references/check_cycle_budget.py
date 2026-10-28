#!/usr/bin/env python3
"""Real CLI boundary scenarios for the retired-instruction ceiling.

The independent rvrun interpreter supplies the exact retirement count.
Virtual expansion and halted padding must not consume that public budget.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/referee'))
from rvasm import asm, write_elf


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--bin-dir', type=Path, default=ROOT / 'target/release')
    ap.add_argument('--source-root', type=Path, default=ROOT,
                    help='source checkout used to build --bin-dir')
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bins = args.bin_dir.resolve()
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(32))
    halt = [asm('addi', 'a0', 'zero', 0), asm('addi', 'a7', 'zero', 93), asm('ecall')]
    programs = [('fibonacci', ROOT / 'guests/fibonacci.elf')]
    for name, words in [('halt', halt), ('expanded-shifts', [
            asm('addi', 't0', 'zero', 1), asm('slli', 't0', 't0', 40),
            asm('srli', 't0', 't0', 32), asm('srai', 't0', 't0', 3), *halt])]:
        elf = out / (name + '.elf')
        write_elf(elf, [{'vaddr': 0x10000, 'data': b''.join(w.to_bytes(4, 'little') for w in words),
                        'flags': 5, 'align': 1}], 0x10000)
        programs.append((name, elf))
    rows = []
    for name, elf in programs:
        case = out / name
        case.mkdir(exist_ok=True)
        commands = []

        def call(label, argv):
            argv = [str(a) for a in argv]
            p = subprocess.run(argv, cwd=case, capture_output=True, text=True, timeout=600)
            (case / (label + '.stdout')).write_text(p.stdout)
            (case / (label + '.stderr')).write_text(p.stderr)
            commands.append({'label': label, 'argv': argv, 'exit': p.returncode})
            return p

        ref = call('reference', [bins / 'rvrun', elf, bytes(32).hex(), '--cycles', 10000])
        if ref.returncode != 0:
            raise RuntimeError('reference failed: ' + ref.stderr)
        retired = int(re.search(r'cycles: (\d+)', ref.stderr).group(1))
        pp = call('preprocess', [bins / 'magnetar-preprocess', '--program', elf, '--vk', 'vk.bin'])
        if pp.returncode != 0:
            raise RuntimeError('preprocess failed: ' + pp.stderr)
        def prove(label, budget, proof, public):
            return call(label, [bins / 'magnetar-prove', '--program', elf, '--input', seed,
                               '--cycles', budget, '--proof', proof, '--public', public])
        def verify(label, budget, proof='proof.bin', public='public.json'):
            return call(label, [bins / 'magnetar-verify', '--vk', 'vk.bin', '--cycles', budget,
                               '--proof', proof, '--public', public])
        honest = prove('prove-exact', retired, 'proof.bin', 'public.json')
        if honest.returncode != 0:
            raise RuntimeError('honest exact-budget proof failed: ' + honest.stderr)
        proof = (case / 'proof.bin').read_bytes()
        proof_retired = int.from_bytes(proof[12:16], 'little')
        public = json.loads((case / 'public.json').read_text())
        checks = {'output': public['output'] == ref.stdout.strip(),
                  'retired': proof_retired == retired,
                  'honest-exact': verify('verify-exact', retired).returncode == 0,
                  'honest-slack': verify('verify-slack', retired + 1).returncode == 0,
                  'verify-one-below': verify('verify-one-below', retired - 1).returncode != 0,
                  'verify-one': verify('verify-one', 1).returncode != 0,
                  'prove-one-below': prove('prove-one-below', retired - 1,
                                           'under.bin', 'under.json').returncode != 0}
        # Lowering the authenticated header cannot make a proof fit a smaller budget.
        mutant = bytearray(proof)
        mutant[12:16] = (retired - 1).to_bytes(4, 'little')
        (case / 'mutant.bin').write_bytes(mutant)
        checks['retired-header-tamper'] = verify('verify-header-tamper', retired - 1,
                                                'mutant.bin').returncode != 0
        public['output'] = ('01' if not public['output'] else
                            ('%02x' % (int(public['output'][:2], 16) ^ 1)) + public['output'][2:])
        (case / 'wrong-output.json').write_text(json.dumps(public))
        checks['wrong-output'] = verify('verify-wrong-output', retired,
                                        public='wrong-output.json').returncode != 0
        row = {'case': name, 'reference_retired': retired,
               'proof_log2_t': int.from_bytes(proof[8:12], 'little'),
               'proof_bytes': len(proof), 'proof_sha256': hashlib.sha256(proof).hexdigest(),
               'elf_sha256': hashlib.sha256(elf.read_bytes()).hexdigest(),
               'checks': checks, 'commands': commands, 'pass': all(checks.values())}
        rows.append(row)
        print(f"CYCLE_BUDGET {name} retired={retired} checks={checks}", flush=True)
    source = args.source_root.resolve()
    diff = subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=source)
    result = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source,
                                                      text=True).strip(),
              'source_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'],
                                                     cwd=source, text=True).strip(),
              'source_dirty_diff_sha256': hashlib.sha256(diff).hexdigest(),
              'source_dirty': bool(diff),
              'binary_sha256': {n: hashlib.sha256((bins / n).read_bytes()).hexdigest()
                                for n in ['magnetar-prove', 'magnetar-verify', 'rvrun']},
              'rows': rows, 'pass': all(r['pass'] for r in rows)}
    (out / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print('CYCLE_BUDGET_PASS' if result['pass'] else 'CYCLE_BUDGET_FAIL')
    return 0 if result['pass'] else 1


if __name__ == '__main__':
    sys.exit(main())
