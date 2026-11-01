---
kind: evidence
---
# artifacts/prover-rate/d/virtual/check-store-native.py

Source `84ce12f0`; sha256 `8deae6d2b9e41483396b990bff9b78a99aa03c8a7548fd0e988e8f0e698837ab`. This is checked partial source; root retains integration authority.

```python
#!/usr/bin/env python3
"""Exact-source native diagnostic and honest/modified statement controls.

Uses immutable CLI copies. Records timing as a diagnostic at the actual padded
trace, never as a 2^20 performance result or security certificate.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--program', type=Path, default=Path('guests/hot-cell-increment.elf'))
    parser.add_argument('--target', type=Path,
                        default=Path(os.environ.get('CARGO_TARGET_DIR', 'target')),
                        help='Cargo target holding the immutable CLI source binaries')
    args = parser.parse_args()
    root = Path.cwd().resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    bins = out / 'immutable-bins'
    bins.mkdir()
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        shutil.copy2(root / args.target / 'release' / name, bins / name)
        (bins / name).chmod(0o555)
    observations = []
    env = os.environ.copy()
    env.update({'MAGNETAR_TIMING': '1', 'MAGNETAR_RSS': '1', 'MAGNETAR_THREADS': '8'})

    def run(name, argv, accepts):
        started = time.monotonic()
        with (out / (name + '.log')).open('w') as log:
            proc = subprocess.Popen([str(x) for x in argv], cwd=out, env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        row = {'name': name, 'argv': [str(x) for x in argv], 'exit': proc.returncode,
               'expected_accept': accepts, 'wall_seconds': time.monotonic() - started,
               'cpu_user_seconds': usage.ru_utime, 'cpu_system_seconds': usage.ru_stime,
               'peak_rss_kib': usage.ru_maxrss}
        observations.append(row)
        assert (proc.returncode == 0) == accepts, row
        # Reject with a clean nonzero exit, not a crash/signal.
        if not accepts:
            assert proc.returncode > 0, row

    program = root / args.program
    seed = bytes(range(32))
    (out / 'input.bin').write_bytes(seed)
    pp = bins / 'magnetar-preprocess'
    prove = bins / 'magnetar-prove'
    verify = bins / 'magnetar-verify'
    run('preprocess', [pp, '--program', program, '--vk', out / 'vk.bin'], True)
    run('prove', [prove, '--program', program, '--input', out / 'input.bin', '--cycles', '8192',
                  '--proof', out / 'proof.bin', '--public', out / 'public.json'], True)

    def verify_argv(proof='proof.bin', public='public.json', vk='vk.bin', cycles='8192'):
        return [verify, '--vk', out / vk, '--cycles', cycles, '--proof', out / proof, '--public', out / public]

    run('honest', verify_argv(), True)
    raw = (out / 'proof.bin').read_bytes()
    for pos in sorted(set([0, len(raw) // 3, len(raw) // 2, len(raw) - 1])):
        modified = bytearray(raw)
        modified[pos] ^= 1
        name = 'proof-flip-' + str(pos)
        (out / (name + '.bin')).write_bytes(modified)
        run(name, verify_argv(proof=name + '.bin'), False)
    public = json.loads((out / 'public.json').read_text())
    for field in ['input', 'output']:
        changed = dict(public)
        value = bytearray.fromhex(public[field])
        assert value, field
        value[0] ^= 1
        changed[field] = value.hex()
        name = 'public-' + field
        (out / (name + '.json')).write_text(json.dumps(changed))
        run(name, verify_argv(public=name + '.json'), False)
    run('other-key-preprocess', [pp, '--program', root / 'guests/fibonacci.elf',
                                '--vk', out / 'other-vk.bin'], True)
    run('other-key', verify_argv(vk='other-vk.bin'), False)
    for cycles in ['8191', '8193']:
        run('request-' + cycles, verify_argv(cycles=cycles), False)
    log_t, retired = struct.unpack_from('<II', raw, 8)
    receipt = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'source_diff_sha256': hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD'], cwd=root)).hexdigest(),
               'native_hostname': platform.node(), 'cpu': next((s.split(':', 1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')), 'UNKNOWN'),
               'logical_cpus': os.cpu_count(), 'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
               'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
               'threads': 8, 'requested_cycles': 8192, 'retired': retired,
               'log_virtual_rows': log_t, 'padded_virtual_rows': 1 << log_t,
               'input_hex': seed.hex(), 'proof_bytes': len(raw), 'vk_bytes': (out / 'vk.bin').stat().st_size,
               'commands': observations, 'sha256': {},
               'scope': 'native development controls on the recorded padded virtual trace; C3 still commits virtual segments; 2^20 profile UNKNOWN; established full-system bits 0; no OS read-denial jail'}
    for p in list(out.iterdir()) + list(bins.iterdir()) + [program, root / 'crates/mspartan/src/consumer.rs']:
        if p.is_file():
            receipt['sha256'][str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('NATIVE_VIRTUAL_CONTROLS_PASS honest=1 proof_flips=4 public_changes=2 cross_key=1 request_changes=2')
    print('TRACE requested=8192 retired=' + str(retired) + ' virtual_rows=' + str(1 << log_t))


if __name__ == '__main__':
    main()
```
