#!/usr/bin/env python3
"""Warmup plus three fresh native verifier children under kernel read denial.

The small C launcher avoids inheriting Python's RSS high-water mark. Proving
measurements remain those of the separate archived worker run.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess

OUT = Path(__file__).resolve().parent
ROOT = next(p for p in OUT.parents if (p / 'Cargo.toml').exists())
PROFILE = ROOT / 'artifacts/prover-rate/d/profile/repaired-442edfa'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    source, launcher = OUT / 'jailer.c', OUT / 'jailer'
    compile_argv = ['cc', '-O2', '-Wall', '-Wextra', str(source), '-o', str(launcher)]
    subprocess.run(compile_argv, check=True)
    binary = PROFILE / 'frozen-bin/magnetar-verify'
    freeze = json.loads((PROFILE / 'freeze.json').read_text())
    assert sha(binary) == freeze['frozen_binaries']['magnetar-verify']
    jail = OUT / 'verify-inputs'
    for name in ['proof.bin', 'vk.bin', 'public.json']:
        assert (jail / name).read_bytes() == (PROFILE / 'e20' / name).read_bytes()
    assert sorted(p.name for p in jail.iterdir()) == ['proof.bin', 'public.json', 'vk.bin']
    guest = ROOT / 'guests/scale/bin/fibonacci-scale.e20.elf'
    assert guest.is_file()
    env = dict(os.environ, RAYON_NUM_THREADS='8', MAGNETAR_THREADS='8', MAGNETAR_VERIFY_REPEAT='1')
    for name in ['MAGNETAR_TIMING', 'MAGNETAR_RSS', 'MAGNETAR_PROFILE_J']:
        env.pop(name, None)
    verifier = [str(binary), '--vk', 'vk.bin', '--cycles', '1048576',
                '--proof', 'proof.bin', '--public', 'public.json']
    argv = [str(launcher), str(binary), str(jail), str(guest), *verifier]
    trials = []
    for i in range(4):
        logpath = OUT / f'verifier-native-{i}.log'
        with logpath.open('w') as log:
            proc = subprocess.run(argv, cwd=jail, env=env, stdout=log, stderr=subprocess.STDOUT)
        text = logpath.read_text()
        assert proc.returncode == 0 and 'LANDLOCK_PROGRAM_READ_DENIED' in text
        assert any(line.startswith('[verify-warm]') and line.endswith(' ACCEPT') for line in text.splitlines())
        native = re.search(r'NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)', text)
        assert native
        trials.append({'warmup': i == 0, 'exit': proc.returncode, 'log': logpath.name,
            'wall_s': int(native[1]) / 1e9, 'cpu_s': float(native[2]) + float(native[3]),
            'rss_kib': int(native[4])})
    measured = trials[1:]
    result = {'status': 'NATIVE_PROFILE_VERIFIER_MEASURED',
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'source': freeze['source_commit'], 'host': platform.node(),
        'cpu': next(s.split(':', 1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')),
        'affinity': sorted(os.sched_getaffinity(0)),
        'cgroup': {n: Path('/sys/fs/cgroup', n).read_text().strip()
                   for n in ['cpu.max', 'memory.max', 'cpuset.cpus.effective']},
        'argv': argv, 'cwd': str(jail), 'compile_argv': compile_argv,
        'hashes': {str(p.relative_to(ROOT)): sha(p) for p in
                   [binary, source, launcher, guest, jail / 'proof.bin', jail / 'vk.bin', jail / 'public.json']},
        'trials': trials, 'median_wall_s': statistics.median(x['wall_s'] for x in measured),
        'median_cpu_s': statistics.median(x['cpu_s'] for x in measured),
        'peak_rss_kib': max(x['rss_kib'] for x in measured),
        'scope': 'Fresh verifier child forked from confined native launcher, including exec/startup/parse/verification; no Python RSS floor. Mandatory EACCES program-read canary. Host differs from proving-profile host; no matched-host or in-process paper timing equivalence. Full-system security remains0; required claims open.'}
    (OUT / 'verifier-native.json').write_text(json.dumps(result, indent=2) + '\n')
    print(result['status'], result['median_wall_s'], result['median_cpu_s'], result['peak_rss_kib'])


if __name__ == '__main__':
    main()
