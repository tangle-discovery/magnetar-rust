#!/usr/bin/env python3
"""Probe cycle-ceiling/row-allocation coupling with bounded address space.

This is resource-behavior evidence, not a forged-execution test. The same tiny
text-assembled halt ELF must not require a giant halted-row allocation solely
because its public retirement ceiling is large. No giant allocation is allowed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import subprocess
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--fixture', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    src, fixture, out = args.source.resolve(), args.fixture.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    binary = src / 'target/release/magnetar-prove'
    elf, seed = fixture / 'halt3/program.elf', fixture / 'seed.bin'
    env = dict(os.environ, MAGNETAR_THREADS='4', RAYON_NUM_THREADS='4')
    receipt = {'host': platform.node(), 'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=src, text=True).strip(),
               'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
               'elf_sha256': hashlib.sha256(elf.read_bytes()).hexdigest(),
               'seed_sha256': hashlib.sha256(seed.read_bytes()).hexdigest(),
               'max_address_space_B': 512 << 20, 'core_limit_B': 0, 'commands': []}
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for budget in [3, 1 << 20, 1 << 24, (1 << 32) - 1]:
        argv = ['taskset', '-c', '0-3', str(binary), '--program', str(elf), '--input', str(seed),
                '--cycles', str(budget), '--proof', f'proof-{budget}.bin', '--public', f'public-{budget}.json']
        start = time.monotonic_ns()
        with (out / f'{budget}.stdout').open('wb') as so, (out / f'{budget}.stderr').open('wb') as se:
            p = subprocess.Popen(argv, cwd=out, env=env, stdout=so, stderr=se, preexec_fn=limits)
            _, status, ru = os.wait4(p.pid, 0); p.returncode = os.waitstatus_to_exitcode(status)
        r = {'budget': budget, 'argv': argv, 'exit': p.returncode, 'wall_ns': time.monotonic_ns() - start,
             'cpu_s': ru.ru_utime + ru.ru_stime, 'maxrss_KiB': ru.ru_maxrss,
             'stdout': (out / f'{budget}.stdout').read_text(errors='replace'),
             'stderr': (out / f'{budget}.stderr').read_text(errors='replace')}
        if p.returncode == 0:
            proof = (out / f'proof-{budget}.bin').read_bytes()
            r.update(proof_sha256=hashlib.sha256(proof).hexdigest(), proof_B=len(proof),
                     log_t=int.from_bytes(proof[8:12], 'little'), retired=int.from_bytes(proof[12:16], 'little'))
        receipt['commands'].append(r)
        (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        print(f'CEILING_ALLOCATION budget={budget} exit={p.returncode} rssKiB={ru.ru_maxrss}', flush=True)
    assert receipt['commands'][0]['exit'] == 0, 'known-good tiny exact proof failed under cap'
    print('CEILING_ALLOCATION_OBSERVED', flush=True)


if __name__ == '__main__':
    main()
