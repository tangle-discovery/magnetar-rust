#!/usr/bin/env python3
"""Reproduce exact-source honest true traces, receipt every command immediately.

Run from repository root with built release binaries. This is a diagnostic
development check, not the outside acceptance or a soundness certificate.
"""
import argparse
import ctypes
import datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import statistics
import struct
import subprocess
import time

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[2]
SEED = 'c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222'


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def landlock(directory):
    """Read/execute allowlist: jail, system runtime libs, proc/sys/dev metadata.

    The requested guest and all repository program files are outside it.
    Fail closed if the kernel cannot enforce the restriction.
    """
    lib = ctypes.CDLL(None, use_errno=True)
    class Ruleset(ctypes.Structure):
        _fields_ = [('handled_access_fs', ctypes.c_uint64)]
    class Rule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]
    rights = 1 | 4 | 8  # EXECUTE | READ_FILE | READ_DIR, ABI1.
    def checked(result):
        if result < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        return result
    fd = checked(lib.syscall(444, ctypes.byref(Ruleset(rights)), 8, 0))
    try:
        for path in [directory, '/lib', '/lib64', '/usr/lib', '/proc', '/sys', '/dev', '/etc/ld.so.cache']:
            p = Path(path)
            if not p.exists():
                continue
            parent = os.open(str(p), os.O_PATH | os.O_CLOEXEC)
            try:
                allowed = rights if p.is_dir() else (1 | 4)
                rule = Rule(allowed, parent)
                checked(lib.syscall(445, fd, 1, ctypes.byref(rule), 0))
            finally:
                os.close(parent)
        checked(lib.prctl(38, 1, 0, 0, 0))  # NO_NEW_PRIVS.
        checked(lib.syscall(446, fd, 0))
    finally:
        os.close(fd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--phase', choices=['proofs', 'verify'], required=True)
    ap.add_argument('--threads', type=int, default=6)
    args = ap.parse_args()
    pair = BASE / 'paired'
    bins = ROOT / 'target/release'
    env = dict(os.environ)
    env.pop('RUSTC_WRAPPER', None)
    env['MAGNETAR_THREADS'] = str(args.threads)
    env['MAGNETAR_TIMING'] = '1'
    env['MAGNETAR_RSS'] = '1'
    env.pop('MAGNETAR_VERIFY_REPEAT', None)
    fixtures = json.loads((pair / 'fixtures.json').read_text())
    receipt = {'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'phase': args.phase, 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
               'source_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip(),
               'source_status': subprocess.check_output(['git', 'status', '--short'], cwd=ROOT, text=True),
               'uname': platform.uname()._asdict(), 'cpu_affinity': sorted(os.sched_getaffinity(0)),
               'environment': {k: env.get(k) for k in ['MAGNETAR_THREADS', 'MAGNETAR_TIMING', 'MAGNETAR_RSS', 'MAGNETAR_VERIFY_REPEAT', 'RUSTFLAGS', 'CARGO_BUILD_TARGET', 'RUSTC_WRAPPER']},
               'binary_hashes': {name: sha(bins / name) for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify', 'rvrun']},
               'source_hashes': {str(p.relative_to(ROOT)): sha(p) for p in [ROOT/'Cargo.toml', ROOT/'Cargo.lock', ROOT/'magnetar.json', *sorted((ROOT/'crates').rglob('*.rs')), *sorted(BASE.glob('*.py')), *sorted(BASE.glob('*.rs'))]},
               'fixtures': fixtures, 'commands': [], 'assessment': 'INCOMPLETE until both true traces, accepts and all controls complete'}
    for path in ['/proc/cpuinfo', '/proc/meminfo', '/proc/pressure/cpu', '/proc/pressure/memory', '/sys/fs/cgroup/cpu.max', '/sys/fs/cgroup/cpu.stat', '/sys/fs/cgroup/cpuset.cpus.effective', '/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory.events']:
        try:
            receipt[path] = Path(path).read_text()
        except OSError as exc:
            receipt[path] = str(exc)
    receipt_path = pair / f'{args.phase}-receipt.json'
    def save():
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
    save()

    def run(argv, name, cwd=ROOT, jailed=False, repeat=None, expected=0):
        command_env = dict(env)
        if jailed:
            # Stage/RSS logging is useful while proving; the fixed timing
            # comparison uses the ordinary verifier environment instead.
            command_env.pop('MAGNETAR_TIMING', None)
            command_env.pop('MAGNETAR_RSS', None)
        if repeat:
            command_env['MAGNETAR_VERIFY_REPEAT'] = str(repeat)
        row = {'argv': [str(x) for x in argv], 'cwd': str(cwd), 'landlock': jailed,
               'repeat': repeat, 'expected_exit': expected, 'status': 'RUNNING', 'log': name + '.log',
               'measurement_environment': {k: command_env.get(k) for k in ['MAGNETAR_THREADS', 'MAGNETAR_TIMING', 'MAGNETAR_RSS', 'MAGNETAR_VERIFY_REPEAT']}}
        receipt['commands'].append(row)
        save()
        start = time.monotonic_ns()
        with (pair / row['log']).open('w') as log:
            proc = subprocess.Popen(row['argv'], cwd=cwd, env=command_env, stdout=log, stderr=subprocess.STDOUT,
                                    preexec_fn=(lambda: landlock(cwd)) if jailed else None)
            _, status, usage = os.wait4(proc.pid, 0)
            code = os.waitstatus_to_exitcode(status)
            proc.returncode = code
        row.update(status='FINISHED', exit=code, wall_ns=time.monotonic_ns()-start,
                   user_seconds=usage.ru_utime, system_seconds=usage.ru_stime, max_rss_kib=usage.ru_maxrss,
                   voluntary_switches=usage.ru_nvcsw, involuntary_switches=usage.ru_nivcsw,
                   log_sha256=sha(pair / row['log']))
        save()
        print(json.dumps(row), flush=True)
        if expected == 0:
            assert code == 0, row
        elif expected == 'reject':
            assert code > 0, row
            assert 'REJECT' in (pair / row['log']).read_text(), row
        else:
            assert code == expected, row
        return row

    if args.phase == 'proofs':
        for fixture in fixtures:
            k = fixture['k']
            n = fixture['requested_rows']
            d = pair / f'e{k}'
            d.mkdir(exist_ok=True)
            elf = pair / fixture['elf']
            assert sha(elf) == fixture['elf_sha256']
            run([bins/'rvrun', elf, SEED, '--cycles', str(n)], f'rvrun-e{k}')
            reference = (pair/f'rvrun-e{k}.log').read_text()
            assert f'cycles: {n}' in reference and fixture['output_hex_reference'] in reference
            run([bins/'magnetar-preprocess', '--program', elf, '--vk', d/'vk.bin'], f'preprocess-e{k}')
            assert (d/'vk.bin').stat().st_size <= 4096
            run([bins/'magnetar-prove', '--program', elf, '--input', pair/'seed.bin', '--cycles', str(n),
                 '--proof', d/'proof.bin', '--public', d/'public.json'], f'prove-e{k}')
            header = struct.unpack_from('<IIIIII', (d/'proof.bin').read_bytes())
            assert header[3] == n, header  # Actual retired instruction count.
            assert header[5] == n, header  # Exact requested count in section0.
            assert json.loads((d/'public.json').read_text())['output'] == fixture['output_hex_reference']
            receipt.setdefault('proofs', {})[f'e{k}'] = {'bytes': (d/'proof.bin').stat().st_size,
                'vk_bytes': (d/'vk.bin').stat().st_size, 'header_u32': header,
                'hashes': {p.name: sha(p) for p in d.iterdir() if p.is_file()}}
            save()
        receipt['assessment'] = 'PAIRED_HONEST_PROOFS_EMITTED; verification controls pending'
    else:
        jail = pair / 'jail'
        jail.mkdir(exist_ok=True)
        shutil.copy2(bins/'magnetar-verify', jail/'magnetar-verify')
        for k in [12, 20]:
            d = pair / f'e{k}'
            for file in ['proof.bin', 'public.json', 'vk.bin']:
                shutil.copyfile(d/file, jail/f'e{k}-{file}')
        # Assert denial in an actual restricted child before claiming a jail.
        probe = os.fork()
        if probe == 0:
            try:
                landlock(jail)
                with open(pair/'fib-exact-e12.elf', 'rb'):
                    pass
            except OSError as exc:
                os._exit(0 if exc.errno == errno.EACCES else 2)
            os._exit(1)
        _, status = os.waitpid(probe, 0)
        assert os.waitstatus_to_exitcode(status) == 0, 'Landlock guest denial did not hold'
        receipt['program_read_denial_probe'] = 'PASS EACCES opening actual guest after restriction'
        receipt['jail_allowlist'] = ['jail directory (contains no program)', '/lib', '/lib64', '/usr/lib', '/proc', '/sys', '/dev', '/etc/ld.so.cache']
        save()
        def verify(k, name, **changes):
            return [jail/'magnetar-verify', '--vk', changes.get('vk', jail/f'e{k}-vk.bin'), '--cycles', str(changes.get('n', 1<<k)),
                    '--proof', changes.get('proof', jail/f'e{k}-proof.bin'), '--public', changes.get('public', jail/f'e{k}-public.json')]
        for k in [12, 20]:
            run(verify(k, ''), f'warmup-e{k}', cwd=jail, jailed=True)
        times = {12: [], 20: []}
        for i in range(7):
            for k in ([12,20] if i % 2 == 0 else [20,12]):
                row = run(verify(k, ''), f'process-e{k}-r{i}', cwd=jail, jailed=True)
                times[k].append(row['wall_ns'])
        warm = {}
        for k in [12, 20]:
            row = run(verify(k, ''), f'warm-e{k}', cwd=jail, jailed=True, repeat=7)
            samples = re.findall(r'\[verify-warm\] run (\d+)/7 ([\d.]+) ms ACCEPT', (pair/row['log']).read_text())
            assert len(samples) == 7
            warm[k] = statistics.median(float(ms) for i,ms in samples if int(i)>1)
            public = json.loads((jail/f'e{k}-public.json').read_text())
            out = bytearray.fromhex(public['output']); out[0] ^= 1
            public['output'] = out.hex()
            (jail/f'e{k}-wrong-output.json').write_text(json.dumps(public)+'\n')
            run(verify(k, '', public=jail/f'e{k}-wrong-output.json'), f'reject-output-e{k}', cwd=jail, jailed=True, expected='reject')
            run(verify(k, '', vk=jail/f'e{32-k}-vk.bin'), f'reject-cross-program-e{k}', cwd=jail, jailed=True, expected='reject')
            # Also test a cross-key instance whose public program identity
            # agrees with the alternate key, beyond the identity guard.
            alternate = json.loads((jail/f'e{k}-public.json').read_text())
            alternate['program'] = json.loads((jail/f'e{32-k}-public.json').read_text())['program']
            (jail/f'e{k}-cross-key-consistent.json').write_text(json.dumps(alternate)+'\n')
            run(verify(k, '', vk=jail/f'e{32-k}-vk.bin', public=jail/f'e{k}-cross-key-consistent.json'),
                f'reject-cross-key-consistent-e{k}', cwd=jail, jailed=True, expected='reject')
            for n in [(1<<k)-1, (1<<k)+1]:
                run(verify(k, '', n=n), f'reject-cycles-e{k}-{n}', cwd=jail, jailed=True, expected='reject')
            proof = (jail/f'e{k}-proof.bin').read_bytes()
            positions = sorted(set([0, 8, 12, 20, len(proof)//4, len(proof)//2, 3*len(proof)//4, len(proof)-1]))
            for pos in positions:
                modified = bytearray(proof); modified[pos] ^= 1
                changed = jail/f'e{k}-flip-{pos}.bin'
                changed.write_bytes(modified)
                run(verify(k, '', proof=changed), f'reject-flip-e{k}-{pos}', cwd=jail, jailed=True, expected='reject')
        process_growth = statistics.median(times[20])/statistics.median(times[12])
        receipt['summary'] = {'primary_measure': 'median of seven fresh-process wall times, one warmup each, interleaved sizes (page cache not flushed)',
            'process_wall_ns': times, 'process_growth': process_growth,
            'warm_compute_median_ms': warm, 'warm_compute_growth': warm[20]/warm[12],
            'growth_bar': 8, 'timing_pass': process_growth <= 8, 'full_system_security': 'UNESTABLISHED',
            'scope': 'diagnostic native controls for this exact ALU-loop pair, not a general succinctness or 120-bit soundness certificate'}
        receipt['assessment'] = 'PAIRED_TRUE_TRACE_DIAGNOSTIC_PASS' if process_growth <= 8 else 'PAIRED_TRUE_TRACE_DIAGNOSTIC_GROWTH_FAIL'
    save()
    print(receipt['assessment'], flush=True)


if __name__ == '__main__':
    main()
