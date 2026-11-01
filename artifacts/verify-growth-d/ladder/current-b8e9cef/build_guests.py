#!/usr/bin/env python3
"""Calibrate the inherited Rust Fibonacci scale source against actual execution.

The historical two-point small-loop fit changes after LLVM unrolling. Refit
the compiled target, then require at most eight halted rows before proving.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

OUT = Path(__file__).resolve().parent
ROOT = next(p for p in OUT.parents if (p / 'Cargo.toml').exists())
SEED = '6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01'


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    (OUT / 'input.bin').write_bytes(bytes.fromhex(SEED))
    bins = ROOT / 'target/release'
    compile_argv = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
                    '-L', 'dependency=' + str(bins / 'deps')]
    for name in ['mvm', 'mprove']:
        compile_argv += ['--extern', name + '=' + str(bins / ('lib' + name + '.rlib'))]
    compile_argv += [str(OUT / 'trace.rs'), '-o', str(OUT / 'trace-native')]
    subprocess.run(compile_argv, cwd=ROOT, check=True)
    rows = []
    for k in [12, 14, 16, 18, 20]:
        dest = OUT / f'e{k}'
        dest.mkdir(exist_ok=True)
        raw, elf = dest / 'guest.raw.elf', dest / 'guest.elf'
        iters = ((1 << k) - 28) // 5
        trials = []
        for trial in range(8):
            env = dict(os.environ, SCALE_ITERS=str(iters))
            argv = ['rustc', '--edition=2021', '-C', 'opt-level=3',
                    '-C', 'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb',
                    '-C', 'panic=abort', '-C', 'code-model=small',
                    '--target', 'riscv64imac-unknown-none-elf',
                    '-C', 'link-arg=-T' + str(ROOT / 'guests/link.ld'),
                    '-C', 'link-arg=--build-id=none',
                    str(ROOT / 'guests/scale/src/fibonacci-scale/main.rs'), '-o', str(raw)]
            with (dest / f'compile-{trial}.log').open('w') as log:
                subprocess.run(argv, env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
            subprocess.run([str(bins / 'normalize'), str(raw), str(elf)], check=True)
            rv = subprocess.run([str(bins / 'rvrun'), str(elf), SEED, '--cycles', str(1 << 24)],
                                text=True, capture_output=True, check=True)
            (dest / f'rvrun-{trial}.log').write_text(rv.stdout + rv.stderr)
            retired = int(re.search(r'cycles: (\d+)', rv.stderr)[1])
            trials.append({'iters': iters, 'retired': retired, 'argv': argv})
            if (1 << k) - 8 <= retired <= (1 << k) - 1:
                break
            iters += ((1 << k) - 1 - retired) // 5
        else:
            raise RuntimeError(f'calibration failed e{k}: {trials}')
        trace = subprocess.check_output([str(OUT / 'trace-native'), str(elf),
                                         str(OUT / 'input.bin'), str(1 << k)], text=True)
        (dest / 'trace.json').write_text(trace)
        t = json.loads(trace)
        assert t['T'] == 1 << k and t['retired'] == retired
        assert t['active_micro_rows'] == retired and t['halted_rows'] <= 8
        # Independent mathematical output reference; the seed sets the pair.
        words = [int.from_bytes(bytes.fromhex(SEED)[i:i+8], 'little') for i in range(0, 32, 8)]
        x, y = words[1:3]
        for _ in range(iters):
            x, y = y, (x + y) & ((1 << 64) - 1)
        assert t['output'] == x.to_bytes(8, 'little').hex()
        row = {'k': k, 'iters': iters, 'elf_sha256': sha(elf), 'trace': t,
               'calibration_trials': trials, 'output_reference': 'independent integer recurrence PASS'}
        rows.append(row)
        (OUT / 'guests.json').write_text(json.dumps(rows, indent=2) + '\n')
        print(f'e{k}: retired={retired}; T={t["T"]}; halted_rows={t["halted_rows"]}; elf={sha(elf)}', flush=True)
    print('GENUINE_GUEST_CALIBRATION_PASS')


if __name__ == '__main__':
    main()
