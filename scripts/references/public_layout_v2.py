#!/usr/bin/env python3
"""Independent source-only native boundary review; retain every child receipt."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import subprocess
import sys
import time


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--mode', choices=['cycle', 'baseline', 'query'], required=True)
    args = ap.parse_args()
    src, out = args.source.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(src / 'scripts/referee'))
    from rvasm import asm, write_elf
    bins = src / 'target/release'
    env = dict(os.environ, MAGNETAR_THREADS='4', RAYON_NUM_THREADS='4')
    for k in ['MAGNETAR_PUBLIC_PROFILE', 'MAGNETAR_TENSOR_PROFILE']:
        env.pop(k, None)
    receipt = {'mode': args.mode, 'source': str(src), 'host': platform.node(),
               'machine': platform.machine(), 'affinity': sorted(os.sched_getaffinity(0)),
               'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text(),
               'cpuset': Path('/sys/fs/cgroup/cpuset.cpus.effective').read_text(),
               'env': {k: env.get(k) for k in ['MAGNETAR_THREADS', 'RAYON_NUM_THREADS']},
               'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=src, text=True).strip(),
               'tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=src, text=True).strip(),
               'dirty': subprocess.check_output(['git', 'status', '--porcelain'], cwd=src, text=True),
               'binaries': {n: sha(bins / n) for n in ['rvrun', 'magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']},
               'cases': [], 'commands': [], 'failures': []}
    (out / 'cpuinfo.txt').write_text(Path('/proc/cpuinfo').read_text())

    def save():
        p = out / 'receipt.json.tmp'
        p.write_text(json.dumps(receipt, indent=2) + '\n')
        p.replace(out / 'receipt.json')

    def call(label, argv, cwd, expect=None):
        argv = [str(x) for x in argv]
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.monotonic_ns()
        p = subprocess.run(['taskset', '-c', '0-3', *argv], cwd=cwd, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = {'label': label, 'argv': ['taskset', '-c', '0-3', *argv], 'cwd': str(cwd),
               'exit': p.returncode, 'stdout': p.stdout.decode(errors='replace'),
               'stderr': p.stderr.decode(errors='replace'), 'wall_ns': time.monotonic_ns() - start,
               'cpu_s': after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
               'cumulative_children_maxrss_KiB': after.ru_maxrss}
        if expect is not None:
            row['expected_success'] = expect
            row['pass'] = (p.returncode == 0) == expect
            if not row['pass']:
                receipt['failures'].append(label)
        receipt['commands'].append(row)
        save()
        print(label, 'exit', p.returncode, 'expected', expect, flush=True)
        return row

    halt = [asm('addi', 'a0', 'zero', 0), asm('addi', 'a7', 'zero', 93), asm('ecall')]
    fixtures = [
        ('halt3', halt),
        ('edge8', [asm('addi', 't0', 't0', 1)] * 5 + halt),
        ('regshift', [asm('addi', 't0', 'zero', 7), asm('addi', 't1', 'zero', 37),
                      asm('sll', 't0', 't0', 't1'), asm('srl', 't0', 't0', 't1'),
                      asm('sra', 't0', 't0', 't1'), *halt]),
        ('input-output9', [asm('addi', 'a7', 'zero', 2), asm('addi', 'a0', 'zero', 8),
                           asm('ecall'), asm('addi', 'a1', 'zero', 8),
                           asm('addi', 'a7', 'zero', 3), asm('ecall'), *halt]),
    ]
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(range(32)))
    receipt['seed_text'] = list(range(32))
    receipt['seed_sha256'] = sha(seed)
    for name, words in fixtures:
        case = out / name
        case.mkdir(exist_ok=True)
        elf = case / 'program.elf'
        write_elf(elf, [{'vaddr': 0x10000, 'data': b''.join(w.to_bytes(4, 'little') for w in words),
                         'flags': 5, 'align': 1}], 0x10000)
        ref = call(name + '/rvrun', [bins / 'rvrun', elf, seed.read_bytes().hex(), '--cycles', 1000], case, True)
        n = int(re.search(r'cycles: (\d+)', ref['stderr']).group(1))
        call(name + '/preprocess', [bins / 'magnetar-preprocess', '--program', elf, '--vk', 'vk.bin'], case, True)

        def prove(label, budget, suffix):
            return call(name + '/' + label, [bins / 'magnetar-prove', '--program', elf, '--input', seed,
                        '--cycles', budget, '--proof', suffix + '.bin', '--public', suffix + '.json'], case,
                        budget >= n or args.mode != 'cycle')

        def verify(label, budget, proof='exact.bin', public='exact.json', vk='vk.bin', expect=True):
            return call(name + '/' + label, [bins / 'magnetar-verify', '--vk', vk, '--cycles', budget,
                        '--proof', proof, '--public', public], case, expect)

        prove('prove-N', n, 'exact')
        proof = (case / 'exact.bin').read_bytes()
        log_t, retired = int.from_bytes(proof[8:12], 'little'), int.from_bytes(proof[12:16], 'little')
        pub = json.loads((case / 'exact.json').read_text())
        checks = {'retired': retired == n, 'output': pub['output'] == ref['stdout'].strip()}
        verify('verify-N', n)
        verify('verify-Nminus1', n - 1, expect=args.mode != 'cycle')
        verify('verify-NgtT', (1 << log_t) + 17)
        verify('verify-zero', 0, expect=False)
        prove('prove-Nminus1', n - 1, 'under')
        prove('prove-requested-padding', (1 << log_t) + 17, 'padding')
        checks['requested_padding_same_bytes'] = proof == (case / 'padding.bin').read_bytes()
        verify('verify-padded-at-N', n, proof='padding.bin', public='padding.json')
        # Authenticated header lowering must fail even when the cheap ceiling permits it.
        mutant = bytearray(proof)
        mutant[12:16] = (n - 1).to_bytes(4, 'little')
        (case / 'lower.bin').write_bytes(mutant)
        verify('verify-header-lowered', n - 1, proof='lower.bin', expect=False)
        # logT is independently bound; changing it cannot authenticate a different layout.
        mutant = bytearray(proof)
        mutant[8:12] = (log_t + 1).to_bytes(4, 'little')
        (case / 'logT.bin').write_bytes(mutant)
        verify('verify-logT-mutant', n, proof='logT.bin', expect=False)
        mutant = bytearray(proof)
        mutant[len(mutant) // 2] ^= 1
        (case / 'flip.bin').write_bytes(mutant)
        verify('verify-byteflip', n, proof='flip.bin', expect=False)
        pub['output'] = '01' + pub['output']
        (case / 'wrong.json').write_text(json.dumps(pub))
        verify('verify-wrong-output', n, public='wrong.json', expect=False)
        # Make program paths unavailable during the key-only smoke.
        hidden = case / 'hidden-program'
        elf.rename(hidden)
        verify('verify-program-absent', n)
        hidden.rename(elf)
        row = {'name': name, 'words': words, 'retired': n, 'log_t': log_t, 'T': 1 << log_t,
               'checks': checks, 'elf_sha256': sha(elf), 'proof_sha256': sha(case / 'exact.bin'),
               'proof_B': len(proof), 'public_sha256': sha(case / 'exact.json'), 'vk_sha256': sha(case / 'vk.bin')}
        receipt['cases'].append(row)
        receipt['failures'] += [name + '/' + k for k, v in checks.items() if not v]
        save()
    # Present a valid proof against another real program key, with and without relabeling.
    case = out / 'halt3'
    other = out / 'regshift/vk.bin'
    verify_other = [bins / 'magnetar-verify', '--vk', other, '--cycles', 1000,
                    '--proof', 'exact.bin', '--public', 'exact.json']
    call('cross-key', verify_other, case, False)
    p = json.loads((case / 'exact.json').read_text())
    p['program'] = json.loads((out / 'regshift/exact.json').read_text())['program']
    (case / 'relabel.json').write_text(json.dumps(p))
    verify_other[-1] = 'relabel.json'
    call('cross-key-relabel', verify_other, case, False)
    receipt['pass'] = not receipt['failures']
    save()
    print('INDEPENDENT_NATIVE_PASS' if receipt['pass'] else 'INDEPENDENT_NATIVE_FAIL')
    return 0 if receipt['pass'] else 1


if __name__ == '__main__':
    sys.exit(main())
