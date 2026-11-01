#!/usr/bin/env python3
"""Source-bound native N-1/N/N+1 check for an RV64I register-shift expansion."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import time


def elf(words):
    code = struct.pack('<' + 'I' * len(words), *words)
    header = b'\x7fELF\x02\x01\x01' + bytes(9)
    header += struct.pack('<HHIQQQIHHHHHH', 2, 243, 1, 0x10000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, 0x1000, 0x10000, 0x10000, len(code), len(code), 0x1000)
    return (header + ph).ljust(0x1000, b'\0') + code


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parents[4]
    dest = a.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    target = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')).resolve()
    bins = target / 'release'
    source = Path(__file__).with_suffix('.rs')
    # addi x1,3; addi x2,5; sll a0,x1,x2; addi a1,8;
    # addi a7,3; ecall; addi a0,0; addi a7,93; ecall.
    words = [0x00300093, 0x00500113, 0x00209533, 0x00800593,
             0x00300893, 0x00000073, 0x00000513, 0x05d00893, 0x00000073]
    (dest / 'register-shift.elf').write_bytes(elf(words))
    (dest / 'input.bin').write_bytes(bytes(32))
    observations = []

    def run(argv):
        i = len(observations)
        start = time.monotonic()
        with (dest / f'command-{i}.log').open('w') as log:
            r = subprocess.run([str(x) for x in argv], cwd=dest, stdout=log, stderr=subprocess.STDOUT)
        observations.append({'argv': [str(x) for x in argv], 'cwd': str(dest),
            'exit': r.returncode, 'wall_seconds': time.monotonic() - start, 'log': f'command-{i}.log'})
        print(f'command={i} exit={r.returncode}', flush=True)
        return r.returncode

    assert run(['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
        '-L', 'dependency=' + str(bins / 'deps'), '--extern', 'mvm=' + str(bins / 'libmvm.rlib'),
        source, '-o', dest / 'check-expansion']) == 0
    assert run([dest / 'check-expansion', dest / 'register-shift.elf']) == 0
    assert run([bins / 'magnetar-preprocess', '--program', dest / 'register-shift.elf', '--vk', dest / 'vk.bin']) == 0
    cases = []
    for n in [8, 9, 10]:
        proof, public = dest / f'proof-{n}.bin', dest / f'public-{n}.json'
        result = run([bins / 'magnetar-prove', '--program', dest / 'register-shift.elf',
            '--input', dest / 'input.bin', '--cycles', n, '--proof', proof, '--public', public])
        row = {'requested': n, 'prove_exit': result, 'verifications': []}
        assert (result == 0) == (n >= 9)
        if result == 0:
            log_t, retired = struct.unpack_from('<II', proof.read_bytes(), 8)
            assert (log_t, retired) == (4, 9)
            assert json.loads(public.read_text())['output'] == '6000000000000000'
            row.update(proof_log_t=log_t, proof_retired=retired, virtual_padded_rows=1 << log_t)
            for requested in [8, 9, 10]:
                result = run([bins / 'magnetar-verify', '--vk', dest / 'vk.bin', '--cycles', requested,
                    '--proof', proof, '--public', public])
                row['verifications'].append({'requested': requested, 'exit': result})
                assert (result == 0) == (requested == n)
        else:
            assert not proof.exists()
        cases.append(row)
    sha = lambda x: hashlib.sha256(x.read_bytes()).hexdigest()
    receipt = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        'source_status': subprocess.check_output(['git', 'status', '--short', '--untracked-files=no'], cwd=root, text=True),
        'root_assessed_base': '464ca042f9626e9634f90935f566061d1c5c75d6',
        'description': '9 retired RV64I instructions, 7-row register SLL, 15 active virtual rows plus one halted row; proof geometry16',
        'commands': observations, 'cases': cases,
        'binary_hashes': {n: sha(bins / n) for n in ['magnetar-prove', 'magnetar-preprocess', 'magnetar-verify']},
        'source_hashes': {str(x.relative_to(root)): sha(x) for x in [source, Path(__file__).resolve(),
            root / 'crates/mvm/src/micro.rs', root / 'crates/mvm/src/virt.rs', root / 'crates/mvm/src/interp.rs',
            root / 'crates/mprove/src/c3.rs', root / 'crates/mprove/src/protocol3.rs', root / 'crates/mprove/src/budget.rs']},
        'hashes': {x.name: sha(x) for x in dest.iterdir() if x.is_file()},
        'environment': {x: os.environ.get(x) for x in ['MAGNETAR_THREADS', 'RAYON_NUM_THREADS']}}
    for name, path in [('cpuinfo', '/proc/cpuinfo'), ('cpu_max', '/sys/fs/cgroup/cpu.max'),
                       ('memory_max', '/sys/fs/cgroup/memory.max'), ('cpuset', '/sys/fs/cgroup/cpuset.cpus.effective')]:
        receipt[name] = Path(path).read_text()
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('NATIVE_MULTIROW_REQUESTED_BOUNDARY_PASS', flush=True)


if __name__ == '__main__':
    main()
