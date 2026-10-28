#!/usr/bin/env python3
"""Build fresh RV64I inputs from text and attribute exact-release verification.

This family is newly assembled, not a recovered historical timing workload.
The five-instruction wrapping Fibonacci loop retires 29+5*loops instructions.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--baseline', type=Path, required=True)
    ap.add_argument('--layout', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--points', type=int, nargs='+', default=[20, 12, 14, 16, 18])
    args = ap.parse_args()
    baseline, layout, out = args.baseline.resolve(), args.layout.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(baseline / 'scripts/referee'))
    from rvasm import asm, write_elf
    bbin, lbin = baseline / 'target/release', layout / 'target/release'
    env = dict(os.environ, MAGNETAR_THREADS='4', RAYON_NUM_THREADS='4')
    for key in ['MAGNETAR_VERIFY_REPEAT', 'MAGNETAR_PUBLIC_LAYOUT_PROFILE', 'MAGNETAR_TIMING', 'MAGNETAR_TENSOR_PROFILE']:
        env.pop(key, None)
    receipt = {'host': platform.node(), 'cpuinfo': Path('/proc/cpuinfo').read_text(),
        'cpuset': Path('/sys/fs/cgroup/cpuset.cpus.effective').read_text(),
        'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text(), 'affinity': [0, 1, 2, 3],
        'threads': 4, 'commands': [], 'points': [], 'source': {}, 'historical_workload': False}
    for name, src, bins in [('baseline', baseline, bbin), ('layout', layout, lbin)]:
        receipt['source'][name] = {'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=src, text=True).strip(),
            'tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=src, text=True).strip(),
            'dirty': subprocess.check_output(['git', 'status', '--porcelain'], cwd=src, text=True),
            'binary_sha256': {n: sha(bins / n) for n in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify', 'rvrun']}}

    def save():
        p = out / 'receipt.json.tmp'
        p.write_text(json.dumps(receipt, indent=2) + '\n'); p.replace(out / 'receipt.json')

    def run(label, argv, cwd, extra=None, success=True):
        argv = ['taskset', '-c', '0-3', *map(str, argv)]
        stdout, stderr = out / (label + '.stdout'), out / (label + '.stderr')
        start = time.monotonic_ns()
        with stdout.open('wb') as so, stderr.open('wb') as se:
            p = subprocess.Popen(argv, cwd=cwd, env=env | (extra or {}), stdout=so, stderr=se)
            peak_threads, affinities = 0, {}
            while True:
                try:
                    tids = list(Path(f'/proc/{p.pid}/task').iterdir())
                    peak_threads = max(peak_threads, len(tids))
                    if len(tids) > len(affinities):
                        affinities = {x.name: sorted(os.sched_getaffinity(int(x.name))) for x in tids}
                except (FileNotFoundError, ProcessLookupError):
                    pass
                pid, status, ru = os.wait4(p.pid, os.WNOHANG)
                if pid: break
                time.sleep(0.005)
            p.returncode = os.waitstatus_to_exitcode(status)
        r = {'label': label, 'argv': argv, 'cwd': str(cwd), 'exit': p.returncode,
             'wall_ns': time.monotonic_ns() - start, 'cpu_s': ru.ru_utime + ru.ru_stime,
             'process_maxrss_KiB': ru.ru_maxrss, 'sampled_peak_threads': peak_threads,
             'sampled_thread_affinities': affinities, 'stdout': stdout.read_text(errors='replace'),
             'stderr': stderr.read_text(errors='replace'), 'expected_success': success}
        receipt['commands'].append(r); save()
        print(label, 'exit', r['exit'], 'wall_s', r['wall_ns'] / 1e9, flush=True)
        if (r['exit'] == 0) != success:
            raise RuntimeError(f'{label} unexpected exit {r["exit"]}')
        return r

    seed = bytes(range(32)); inp = out / 'seed.bin'; inp.write_bytes(seed)
    receipt['seed_text'] = list(seed); receipt['seed_sha256'] = sha(inp)
    for exponent in args.points:
        case = out / f'e{exponent}'; case.mkdir(exist_ok=True)
        loops = ((3 * (1 << exponent) // 4) - 29) // 5
        expected_retired = 29 + 5 * loops
        words = [asm('nop')] * 12
        for offset, reg in [(8, 's0'), (16, 's1')]:
            words += [asm('addi', 'a0', 'zero', offset), asm('addi', 'a7', 'zero', 2),
                      asm('ecall'), asm('addi', reg, 'a0', 0)]
        hi = (loops + 0x800) >> 12; lo = loops - (hi << 12)
        words += [asm('lui', 't0', hi), asm('addi', 't0', 't0', lo),
                  asm('add', 't1', 's0', 's1'), asm('addi', 's0', 's1', 0),
                  asm('addi', 's1', 't1', 0), asm('addi', 't0', 't0', -1), asm('bne', 't0', 'zero', -16),
                  asm('addi', 'a0', 's0', 0), asm('addi', 'a1', 'zero', 8), asm('addi', 'a7', 'zero', 3), asm('ecall'),
                  asm('addi', 'a0', 'zero', 0), asm('addi', 'a7', 'zero', 93), asm('ecall')]
        elf = case / 'fibonacci.elf'
        write_elf(elf, [{'vaddr': 0x10000, 'data': b''.join(w.to_bytes(4, 'little') for w in words), 'flags': 5, 'align': 1}], 0x10000)
        x, y = int.from_bytes(seed[8:16], 'little'), int.from_bytes(seed[16:24], 'little')
        for _ in range(loops): x, y = y, (x + y) & ((1 << 64) - 1)
        expected_output = x.to_bytes(8, 'little').hex()
        point = {'exponent': exponent, 'loops': loops, 'words': words, 'elf_sha256': sha(elf),
                 'expected_retired': expected_retired, 'expected_output': expected_output, 'status': 'UNKNOWN'}
        receipt['points'].append(point); save()
        ref = run(f'e{exponent}-reference', [bbin / 'rvrun', elf, seed.hex(), '--cycles', 1 << exponent], case)
        assert ref['stdout'].strip() == expected_output
        assert int(re.search(r'cycles: (\d+)', ref['stderr']).group(1)) == expected_retired
        run(f'e{exponent}-preprocess', [bbin / 'magnetar-preprocess', '--program', elf, '--vk', 'vk.bin'], case)
        run(f'e{exponent}-prove', [bbin / 'magnetar-prove', '--program', elf, '--input', inp,
            '--cycles', 1 << exponent, '--proof', 'proof.bin', '--public', 'public.json'], case)
        proof = (case / 'proof.bin').read_bytes()
        point.update(proof_B=len(proof), log_t=int.from_bytes(proof[8:12], 'little'),
                     retired=int.from_bytes(proof[12:16], 'little'),
                     hashes={n: sha(case / n) for n in ['vk.bin', 'proof.bin', 'public.json']})
        assert point['log_t'] == exponent and point['retired'] == expected_retired
        assert json.loads((case / 'public.json').read_text())['output'] == expected_output
        # The verifier's working directory contains no guest ELF.
        jail = case / 'key-only'; jail.mkdir(exist_ok=True)
        for name in ['vk.bin', 'proof.bin', 'public.json']:
            (jail / name).write_bytes((case / name).read_bytes())
        base = [bbin / 'magnetar-verify', '--vk', 'vk.bin', '--cycles', 1 << exponent,
                '--proof', 'proof.bin', '--public', 'public.json']
        run(f'e{exponent}-honest', base, jail)
        positions = sorted(set(range(0, len(proof), max(len(proof) // 16, 1))) | {len(proof) - 1})
        for pos in positions:
            mutant = bytearray(proof); mutant[pos] ^= 1; (jail / 'mutant.bin').write_bytes(mutant)
            argv = base.copy(); argv[6] = 'mutant.bin'
            run(f'e{exponent}-flip{pos}', argv, jail, success=False)
        wrong = json.loads((jail / 'public.json').read_text()); wrong['output'] = '01' + wrong['output'][2:]
        (jail / 'wrong.json').write_text(json.dumps(wrong))
        argv = base.copy(); argv[8] = 'wrong.json'; run(f'e{exponent}-wrong-output', argv, jail, success=False)
        other = out.parent / 'cycle-native/regshift/vk.bin'
        argv = base.copy(); argv[2] = other
        run(f'e{exponent}-cross-key', argv, jail, success=False)
        wrong = json.loads((jail / 'public.json').read_text())
        wrong['program'] = json.loads((other.parent / 'exact.json').read_text())['program']
        (jail / 'cross.json').write_text(json.dumps(wrong)); argv[8] = 'cross.json'
        run(f'e{exponent}-cross-key-relabel', argv, jail, success=False)
        run(f'e{exponent}-warmup', base, jail)
        measured = [run(f'e{exponent}-timed{i}', base, jail) for i in range(3)]
        point['median_wall_ns'] = statistics.median(r['wall_ns'] for r in measured)
        point['median_cpu_s'] = statistics.median(r['cpu_s'] for r in measured)
        instrumented = base.copy(); instrumented[0] = lbin / 'magnetar-verify'
        prof = run(f'e{exponent}-profile', instrumented, jail,
                   {'MAGNETAR_PUBLIC_LAYOUT_PROFILE': '1', 'MAGNETAR_VERIFY_REPEAT': '4'})
        assert prof['stderr'].count(' ms ACCEPT') == 4
        point['status'] = 'CHECKED'; point['rejection_positions'] = positions; save()
    print('FRESH_SCALE_CHECKED', flush=True)


if __name__ == '__main__':
    main()
