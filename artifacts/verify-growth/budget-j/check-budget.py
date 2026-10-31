#!/usr/bin/env python3
"""Native cycle-budget truth table; deliberately uses no proof internals."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def elf(words):
    code = struct.pack('<' + 'I' * len(words), *words)
    header = b'\x7fELF\x02\x01\x01' + bytes(9)
    header += struct.pack('<HHIQQQIHHHHHH', 2, 243, 1, 0x10000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, 0x1000, 0x10000, 0x10000, len(code), len(code), 0x1000)
    return (header + ph).ljust(0x1000, b'\0') + code


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--phase', choices=['before', 'after'], required=True)
    p.add_argument('--bins', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parents[3]
    dest = a.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    bins = a.bins.resolve()
    # Tiny exits after exactly 3 RV64I instructions. The loop exits after
    # 1 + 2*1023 + 2 = 2049 instructions, independent of the seed.
    (dest / 'tiny.elf').write_bytes(elf([0x05d00893, 0x00000513, 0x00000073]))
    (dest / 'loop2049.elf').write_bytes(elf([0x3ff00093, 0xfff08093, 0xfe009ee3, 0x05d00893, 0x00000073]))
    (dest / 'input.bin').write_bytes(bytes(range(32)))
    commands, cases = [], []

    def run(argv):
        i = len(commands)
        start = time.monotonic()
        with (dest / f'command-{i}.log').open('w') as log:
            r = subprocess.run([str(x) for x in argv], cwd=dest, stdout=log, stderr=subprocess.STDOUT)
        commands.append({'argv': [str(x) for x in argv], 'cwd': str(dest), 'exit': r.returncode,
                         'wall_seconds': time.monotonic() - start, 'log': f'command-{i}.log'})
        print(f'{i}: exit={r.returncode} ' + ' '.join(str(x) for x in argv), flush=True)
        return r.returncode

    for guest in ['tiny', 'loop2049']:
        assert run([bins / 'magnetar-preprocess', '--program', dest / f'{guest}.elf', '--vk', dest / f'{guest}.vk']) == 0
    for guest, n, verify_ns in [('tiny', 1, [1, 2, 3]), ('tiny', 3, [3, 2, 4, 12, 0]),
                                ('tiny', 12, [12, 11, 13]), ('loop2049', 2048, [2048]),
                                ('loop2049', 2049, [2049, 2048, 2050]),
                                ('tiny', 2049, [2049, 2048, 2050])]:
        name = f'{guest}-{n}'
        rc = run([bins / 'magnetar-prove', '--program', dest / f'{guest}.elf', '--input', dest / 'input.bin',
                  '--cycles', str(n), '--proof', dest / f'{name}.proof', '--public', dest / f'{name}.json'])
        row = {'guest': guest, 'retired_instructions': 3 if guest == 'tiny' else 2049,
               'requested': n, 'prove_exit': rc, 'verifications': []}
        if rc == 0:
            proof_bytes = (dest / f'{name}.proof').read_bytes()
            row['proof_log_t'], row['proof_retired'] = struct.unpack_from('<II', proof_bytes, 8)
            assert row['proof_retired'] == row['retired_instructions'], row
            for v in verify_ns:
                vr = run([bins / 'magnetar-verify', '--vk', dest / f'{guest}.vk', '--cycles', str(v),
                          '--proof', dest / f'{name}.proof', '--public', dest / f'{name}.json'])
                row['verifications'].append({'requested': v, 'exit': vr})
            if a.phase == 'after' and guest == 'tiny' and n == 12:
                # Change the serialized request AND the verifier flag. This
                # passes integer equality and must fail cryptographic binding.
                changed = bytearray(proof_bytes)
                assert struct.unpack_from('<I', changed, 16)[0] == 4
                struct.pack_into('<I', changed, 20, n + 1)
                (dest / 'changed-request.proof').write_bytes(changed)
                row['changed_field_and_flag_exit'] = run([bins / 'magnetar-verify',
                    '--vk', dest / 'tiny.vk', '--cycles', str(n + 1),
                    '--proof', dest / 'changed-request.proof', '--public', dest / f'{name}.json'])
                assert row['changed_field_and_flag_exit'] > 0, row
        cases.append(row)
    receipt = {'phase': a.phase, 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'source_status': subprocess.check_output(['git', 'status', '--short'], cwd=root, text=True),
               'uname': platform.uname()._asdict(), 'commands': commands, 'cases': cases,
               'hashes': {str(x.relative_to(dest)): sha(x) for x in dest.rglob('*') if x.is_file()},
               'binary_hashes': {x: sha(bins / x) for x in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']},
               'source_hashes': {x: sha(root / x) for x in ['crates/mprove/src/c3.rs', 'crates/mprove/src/protocol3.rs',
                                 'crates/mvm/src/micro.rs', 'crates/mprove/src/bin/magnetar-prove.rs',
                                 'crates/mprove/src/bin/magnetar-verify.rs']}}
    for name, path in [('cpuinfo', '/proc/cpuinfo'), ('cpu_max', '/sys/fs/cgroup/cpu.max'),
                       ('memory_max', '/sys/fs/cgroup/memory.max'), ('cpuset', '/sys/fs/cgroup/cpuset.cpus.effective')]:
        try:
            receipt[name] = Path(path).read_text()
        except OSError as e:
            receipt[name] = str(e)
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    if a.phase == 'after':
        for row in cases:
            assert (row['prove_exit'] == 0) == (row['retired_instructions'] <= row['requested']), row
            for v in row['verifications']:
                assert (v['exit'] == 0) == (v['requested'] == row['requested']), row
        print('STRICT_REQUESTED_BUDGET_PASS', flush=True)
    else:
        print('BASELINE_BUDGET_TABLE_RECORDED', flush=True)


if __name__ == '__main__':
    main()
