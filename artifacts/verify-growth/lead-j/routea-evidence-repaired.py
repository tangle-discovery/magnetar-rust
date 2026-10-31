#!/usr/bin/env python3
"""Source-bound native Route A diagnostics. Never infer growth from a partial pair."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import statistics
import struct
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
SEED = 'c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic(path, value):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, indent=2) + '\n')
    tmp.replace(path)


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


class Experiment:
    def __init__(self, dest, phase):
        self.dest = dest
        self.phase = phase
        self.env = os.environ.copy()
        self.env.update(PATH='/nix/profile/bin:' + self.env.get('PATH', ''),
                        MAGNETAR_THREADS='6', RUSTC_WRAPPER='',
                        GUEST_ELF=str(ROOT / 'guests/fibonacci.elf'))
        self.env.pop('MAGNETAR_VERIFY_REPEAT', None)
        self.env.pop('MAGNETAR_VERIFY_WARMUP', None)
        self.receipt_path = dest / (phase + '.json')
        if self.receipt_path.exists():
            raise RuntimeError('existing receipt: use a unique output directory')
        self.data = {
            'kind': 'evidence', 'phase': phase, 'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            'source_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip(),
            'working_diff': subprocess.check_output(['git', 'diff', '--stat'], cwd=ROOT, text=True),
            'branch': subprocess.check_output(['git', 'branch', '--show-current'], cwd=ROOT, text=True).strip(),
            'hostname': socket.gethostname(), 'platform': platform.platform(),
            'cpuinfo': read('/proc/cpuinfo'), 'affinity': sorted(os.sched_getaffinity(0)),
            'cpu_max': read('/sys/fs/cgroup/cpu.max'), 'memory_max': read('/sys/fs/cgroup/memory.max'),
            'cpuset': read('/sys/fs/cgroup/cpuset.cpus.effective'), 'meminfo': read('/proc/meminfo'),
            'rustc': subprocess.check_output(['rustc', '-vV'], env=self.env, text=True),
            'cargo': subprocess.check_output(['cargo', '-V'], env=self.env, text=True),
            'environment': {k: v for k, v in self.env.items() if k.startswith(('MAGNETAR_', 'RUSTFLAGS', 'RUSTC_WRAPPER', 'CARGO_TARGET_DIR'))},
            'input_hex': SEED, 'commands': [], 'hashes': {}, 'status': 'RUNNING',
            'scope': 'Diagnostics on root-integrated strict-cycle source while required soundness premises remain open. Program-free verifier cwd, not an OS file-read-denial jail. No speedup claim across hardware/source.'}
        # Bound all protocol/library source and vendored dependencies, not only the CLI.
        for path in sorted(ROOT.rglob('*')):
            rel = path.relative_to(ROOT)
            if path.is_file() and (rel.parts[0] in ('crates', 'vendor', '.cargo') or str(rel) in ('Cargo.toml', 'Cargo.lock', 'magnetar.json', 'artifacts/verify-growth/lead-j/routea-evidence-repaired.py')):
                self.data['hashes'][str(rel)] = sha(path)
        self.save()

    def save(self):
        atomic(self.receipt_path, self.data)

    def command(self, label, argv, cwd=None, additions=None, expected=0):
        log = self.dest / (label + '.log')
        assert not log.exists(), log
        env = self.env.copy()
        env.update(additions or {})
        row = {'label': label, 'argv': list(map(str, argv)), 'cwd': str(cwd or ROOT),
               'environment_additions': additions or {}, 'expected_exit': expected,
               'log': str(log.relative_to(self.dest)), 'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
               'status': 'RUNNING'}
        self.data['commands'].append(row)
        self.save()
        start = time.monotonic()
        stop = threading.Event()
        with log.open('w') as f:
            proc = subprocess.Popen(row['argv'], cwd=cwd or ROOT, env=env, stdout=f, stderr=subprocess.STDOUT)
            row['pid'] = proc.pid

            def snapshot():
                while not stop.is_set():
                    progress = {'label': label, 'pid': proc.pid, 'elapsed_s': time.monotonic() - start,
                                'proc_status': read(f'/proc/{proc.pid}/status'),
                                'proc_stat': read(f'/proc/{proc.pid}/stat'),
                                'cpu_stat': read('/sys/fs/cgroup/cpu.stat'),
                                'memory_current': read('/sys/fs/cgroup/memory.current'),
                                'memory_events': read('/sys/fs/cgroup/memory.events'),
                                'cpu_pressure': read('/proc/pressure/cpu'),
                                'memory_pressure': read('/proc/pressure/memory')}
                    atomic(self.dest / (label + '.partial.json'), progress)
                    with (self.dest / (label + '.progress.jsonl')).open('a') as progress_log:
                        progress_log.write(json.dumps(progress) + '\n')
                    stop.wait(10)

            sampler = threading.Thread(target=snapshot, daemon=True)
            sampler.start()
            _, status, usage = os.wait4(proc.pid, 0)
            wall = time.monotonic() - start
            proc.returncode = os.waitstatus_to_exitcode(status)
            stop.set()
            sampler.join()
        row.update(exit=proc.returncode, wall_s=wall, user_s=usage.ru_utime,
                   sys_s=usage.ru_stime, cpu_s=usage.ru_utime + usage.ru_stime,
                   peak_rss_bytes=usage.ru_maxrss * 1024, status='FINISHED', log_sha256=sha(log))
        self.save()
        print(json.dumps(row), flush=True)
        if (expected == 0 and proc.returncode != 0) or (expected == 'reject' and proc.returncode <= 0):
            raise RuntimeError(f'{label}: unexpected exit {proc.returncode}')
        return row

    def binaries(self):
        for name in ('magnetar-preprocess', 'magnetar-prove', 'magnetar-verify'):
            p = ROOT / 'target/release' / name
            self.data['hashes'][str(p.relative_to(ROOT))] = sha(p)
        self.save()

    def checks(self):
        self.command('build', ['cargo', 'build', '--release', '--offline', '--locked'])
        self.binaries()
        self.command('selfcheck', ['bash', 'scripts/selfcheck.sh'])
        self.command('current-binding', ['python3', 'scripts/check-current-binding.py', '--out', str(self.dest / 'binding'), '--seed', SEED])
        # Extra controls on exactly the native current-binding honest proof.
        d = self.dest / 'binding'
        public = json.loads((d / 'public.json').read_text())
        assert public['output'], 'control needs output bytes'
        public['output'] = bytes([int(public['output'][:2], 16) ^ 1]).hex() + public['output'][2:]
        (d / 'wrong-output.json').write_text(json.dumps(public) + '\n')
        self.command('cross-preprocess', [ROOT / 'target/release/magnetar-preprocess', '--program', ROOT / 'guests/hot-cell-increment.elf', '--vk', d / 'wrong-vk.bin'])
        for label, vk, pub in [('wrong-output', 'vk.bin', 'wrong-output.json'), ('cross-program', 'wrong-vk.bin', 'public.json')]:
            self.command(label, [ROOT / 'target/release/magnetar-verify', '--vk', d / vk, '--cycles', '8192', '--proof', d / 'proof.bin', '--public', d / pub], cwd=d, expected='reject')
        self.data['verdict'] = 'NATIVE_CONTROLS_PASS'

    def pair(self):
        self.binaries()
        bins = ROOT / 'target/release'
        self.data['rungs'] = []
        for k in (12, 20):
            d = self.dest / f'e{k}'
            d.mkdir()
            elf = ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
            (d / 'seed.bin').write_bytes(bytes.fromhex(SEED))
            self.data['hashes'][str(elf.relative_to(ROOT))] = sha(elf)
            self.command(f'e{k}-preprocess', [bins / 'magnetar-preprocess', '--program', elf, '--vk', d / 'vk.bin'])
            self.command(f'e{k}-prove', [bins / 'magnetar-prove', '--program', elf, '--input', d / 'seed.bin', '--cycles', str(1 << k), '--proof', d / 'proof.bin', '--public', d / 'public.json'], additions={'MAGNETAR_TIMING': '1', 'MAGNETAR_RSS': '1'})
            raw = (d / 'proof.bin').read_bytes()
            magic, version, log_t, retired = struct.unpack('<4sIII', raw[:16])
            assert log_t == k, (k, log_t)
            assert (1 << (k - 1)) < retired <= (1 << k), (k, retired)
            rung = {'k': k, 'magic_hex': magic.hex(), 'version': version, 'log2_t': log_t,
                    'retired': retired, 'proof_bytes': len(raw), 'proof_sha256': sha(d / 'proof.bin'),
                    'public_sha256': sha(d / 'public.json'), 'vk_sha256': sha(d / 'vk.bin')}
            self.data['rungs'].append(rung)
            self.save()
        # Interleave process-cold runs after both proofs, so all compared verification
        # measurements share a completed-proving regime. One warm-up then seven pairs.
        for i in range(8):
            for k in ((12, 20) if i % 2 == 0 else (20, 12)):
                d = self.dest / f'e{k}'
                row = self.command(f'e{k}-verify-{i}', [bins / 'magnetar-verify', '--vk', d / 'vk.bin', '--cycles', str(1 << k), '--proof', d / 'proof.bin', '--public', d / 'public.json'], cwd=d)
                assert 'ACCEPT' in (self.dest / row['log']).read_text()
        medians = {}
        for k in (12, 20):
            rows = [r for r in self.data['commands'] if r['label'].startswith(f'e{k}-verify-') and not r['label'].endswith('-0')]
            medians[str(k)] = {m: statistics.median(r[m] for r in rows) for m in ('wall_s', 'cpu_s', 'peak_rss_bytes')}
        ratio = medians['20']['wall_s'] / medians['12']['wall_s']
        self.data.update(medians=medians, wall_growth=ratio, wall_growth_le_8=ratio <= 8,
                         verdict='PAIRED_TRUE_TRACE_PASS' if ratio <= 8 else 'PAIRED_TRUE_TRACE_GROWTH_FAIL')

    def finish(self):
        for f in sorted(self.dest.rglob('*')):
            if f.is_file() and f != self.receipt_path and not f.name.endswith('.tmp'):
                self.data['hashes']['output/' + str(f.relative_to(self.dest))] = sha(f)
        self.data['status'] = 'FINISHED'
        self.save()
        print(self.data['verdict'], flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--phase', choices=['checks', 'pair'], required=True)
    args = p.parse_args()
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    exp = Experiment(args.out, args.phase)
    try:
        getattr(exp, args.phase)()
        exp.finish()
    except Exception as error:
        exp.data.update(status='FAILED', error=str(error))
        exp.save()
        raise


if __name__ == '__main__':
    main()
