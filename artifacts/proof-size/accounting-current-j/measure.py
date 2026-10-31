#!/usr/bin/env python3
"""Produce only the small strict proof; large proofs are imported from the lead."""
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time
import account as a


def call(argv, log):
    start = time.monotonic_ns()
    with open(log, 'wb') as stream:
        proc = subprocess.Popen(list(map(str, argv)), cwd=a.ROOT, stdout=stream, stderr=subprocess.STDOUT,
            env={**os.environ, 'RAYON_NUM_THREADS': '8', 'MAGNETAR_TIMING': '1'})
        _, status, use = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
    return {'argv': list(map(str, argv)), 'exit': proc.returncode, 'wall_ns': time.monotonic_ns()-start,
            'user_s': use.ru_utime, 'system_s': use.ru_stime, 'peak_rss_KiB': use.ru_maxrss,
            'log': str(log.relative_to(a.ARTIFACT_ROOT))}


def main():
    out = a.BASE/'current-small'
    out.mkdir(exist_ok=True)
    if (out/'receipt.json').exists():
        raise SystemExit('retained receipt exists; choose a new experiment path')
    guest = 'guests/fibonacci.elf'
    shutil.copyfile(a.ROOT/guest, out/'guest.elf')
    seed = bytes(range(32))
    (out/'seed.bin').write_bytes(seed)
    (out/'seed.hex').write_text(seed.hex()+'\n')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=a.ROOT, text=True).strip()
    tracked = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--',
        'crates', 'Cargo.toml', 'Cargo.lock', '.cargo', 'vendor', 'magnetar.json'], cwd=a.ROOT, text=True).splitlines()
    assert subprocess.run(['git', 'diff', '--quiet', commit, '--', 'crates', 'Cargo.toml', 'Cargo.lock', '.cargo', 'vendor', 'magnetar.json'], cwd=a.ROOT).returncode == 0
    op = lambda n: str((out/n).relative_to(a.ARTIFACT_ROOT))
    r = {'schema': 'magnetar-proof-accounting-current-v2', 'mode': 'current-small', 'commit': commit,
         'source_tree': subprocess.check_output(['git', 'rev-parse', commit+'^{tree}'], cwd=a.ROOT, text=True).strip(),
         'source_files': {p: a.digest(a.ROOT/p) for p in tracked},
         'binaries': {f'target/release/magnetar-{x}': a.digest(a.ROOT/f'target/release/magnetar-{x}') for x in ['preprocess','prove','verify']},
         'decoder': {'source': a.digest(a.BASE/'decode.rs'), 'binary': a.digest(a.BASE/'decode')},
         'parser_source': a.digest(a.BASE/'account.py'), 'guest': guest, 'guest_artifact': op('guest.elf'),
         'input_hex': seed.hex(), 'requested_cycles': 4096, 'security_bits': json.loads((a.ROOT/'magnetar.json').read_text())['security_bits'],
         'classification': 'unsafe-baseline diagnostics; target120; whole-system soundness unestablished',
         'hardware': {'sandbox': 'sandbox-b95e24b0dcb1', 'hostname': platform.node(), 'platform': platform.platform(),
                      'affinity': sorted(os.sched_getaffinity(0)), 'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                      'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
                      'lscpu': subprocess.check_output(['lscpu'], text=True)},
         'environment': {'RAYON_NUM_THREADS':'8','MAGNETAR_TIMING':'1'},
         'toolchain': subprocess.check_output(['rustc','--version'], text=True).strip(),
         'build_command': ['cargo','build','--release','--offline','--locked'],
         'commands': [], 'complete': False}
    for label, args in [('preprocess', ['--program', guest, '--vk', str(out/'vk.bin')]),
                        ('prove', ['--program', guest, '--input', str(out/'seed.bin'), '--cycles','4096', '--proof', str(out/'proof.bin'), '--public', str(out/'public.json')]),
                        ('verify', ['--vk', str(out/'vk.bin'), '--cycles','4096','--proof',str(out/'proof.bin'),'--public',str(out/'public.json')])]:
        run = call([a.ROOT/f'target/release/magnetar-{label}', *args], out/(label+'.log'))
        r['commands'].append(run)
        (out/'receipt.json').write_text(json.dumps(r,indent=2)+'\n')
        if run['exit']:
            raise SystemExit(f'{label} exit {run["exit"]}')
    r['files'] = {op(n): a.digest(out/n) for n in ['guest.elf','proof.bin','vk.bin','seed.bin','public.json']}
    r['complete'] = True
    (out/'receipt.json').write_text(json.dumps(r,indent=2)+'\n')
    print('BOUND_CURRENT_SMALL', r['files'][op('proof.bin')]['bytes'], commit)


if __name__ == '__main__':
    main()
