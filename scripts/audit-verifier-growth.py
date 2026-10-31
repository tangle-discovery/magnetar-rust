#!/usr/bin/env python3
"""Cold native verification on source-bound, executed trace fixtures.

The JSON case file maps "12", "14", "20" to objects with program, seed,
vk, proof and public paths, relative to that JSON file. e14 is required for
the independent <=2x proof-size gate. This diagnostic never prints SOLVED.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import signal
import statistics
import struct
import subprocess
import threading
import time


class ControlFailure(ValueError):
    """A measured native acceptance/rejection control failed."""


def wait_bounded(argv, cwd, log, timeout):
    # Popen.wait(timeout=...) polls with sleeps up to50ms on this Python.
    # Blocking waitpid observes actual process exit; a separate watchdog owns
    # the deadline and the complete process group, including build children.
    process = subprocess.Popen(argv, cwd=cwd, stdout=log, stderr=subprocess.STDOUT,
                               start_new_session=True)
    expired = threading.Event()

    def terminate():
        if process.poll() is None:
            expired.set()
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    watchdog = threading.Timer(timeout, terminate)
    watchdog.daemon = True
    watchdog.start()
    try:
        code = process.wait()
    finally:
        watchdog.cancel()
        watchdog.join()
    return code, expired.is_set()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def framing(data):
    if len(data) < 16 or data[:4] != b'MAGP':
        raise ValueError('bad proof header')
    version, log_t, retired = struct.unpack_from('<III', data, 4)
    if version != 1 or not 3 <= log_t <= 24 or not 0 < retired <= 1 << log_t:
        raise ValueError('unsupported proof geometry')
    offset = 16
    for _ in range(10):
        if offset + 4 > len(data):
            raise ValueError('truncated section length')
        size, = struct.unpack_from('<I', data, offset)
        offset += 4 + size
        if offset > len(data):
            raise ValueError('truncated section payload')
    if offset != len(data):
        raise ValueError('noncanonical trailing bytes')
    return {'version': version, 'log2_trace_rows': log_t, 'retired': retired}


def executed_case(power, header, public, seed, execution):
    native = execution['mvm']
    ref = execution['normalize']
    cycles = 1 << power
    if not execution['agrees'] or native != ref:
        raise ValueError('native interpreter disagreement')
    if not native['halted'] or not cycles // 2 < native['cycles'] <= cycles:
        raise ValueError('not a halted execution in the true native cycle bucket')
    if header['retired'] != native['cycles']:
        raise ValueError('proof retired count differs from executed count')
    if public['input'] != seed.hex() or public['output'] != native['output']:
        raise ValueError('public input/output differs from native execution')


def self_test():
    # Structural/eligibility calibration only; full runs always call the real
    # cryptographic verifier. No fabricated proof is a positive crypto control.
    good = b'MAGP' + struct.pack('<III', 1, 12, 3141) + bytes(40)
    header = framing(good)
    for bad in [good[:15], good[:-1], good + b'\0', good[:16] + b'\xff'*4 + good[20:]]:
        try:
            framing(bad)
        except ValueError:
            pass
        else:
            raise AssertionError('malformed framing accepted')
    seed = bytes(32)
    public = {'input': seed.hex(), 'output': '00'}
    native = {'halted': True, 'cycles': 3141, 'output': '00'}
    execution = {'mvm': native, 'normalize': dict(native), 'agrees': True}
    executed_case(12, header, public, seed, execution)
    cases = [
        (20, header, public, execution),  # short halt relabelled as2^20
        (12, dict(header, retired=3140), public, execution),
        (12, header, dict(public, output='01'), execution),
        (12, header, public, dict(execution, agrees=False)),
        (12, header, public, dict(execution, mvm=dict(native, halted=False))),
    ]
    for power, h, p, e in cases:
        try:
            executed_case(power, h, p, seed, e)
        except ValueError:
            pass
        else:
            raise AssertionError('degraded execution eligibility accepted')
    print('GROWTH_RULER_CALIBRATION_PASS structural=4 eligibility=5; crypto acceptance not assessed')


def hardware():
    files = ['/proc/cpuinfo', '/proc/self/cgroup', '/sys/fs/cgroup/cpu.max',
             '/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/cpuset.cpus.effective',
             '/sys/fs/cgroup/cpu.stat', '/proc/pressure/cpu']
    return {'uname': list(os.uname()), 'affinity': sorted(os.sched_getaffinity(0)),
            'files': {p: Path(p).read_text() if Path(p).exists() else None for p in files}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--runs', type=int, default=9)
    parser.add_argument('--timeout', type=float, default=60)
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if (args.cases is None or args.out is None or args.runs < 3 or
            not math.isfinite(args.timeout) or args.timeout <= 0):
        parser.error('--cases, --out, runs>=3 and positive timeout required')
    root = Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    receipt = {'kind': 'evidence', 'status': 'UNKNOWN', 'hardware': hardware(),
               'scope': 'growth diagnostic; whole-system security and fixed-check verdict unassessed',
               'cases': {}, 'commands': [], 'samples': [], 'environment': {
                   k: os.environ[k] for k in ['MAGNETAR_THREADS', 'RAYON_NUM_THREADS',
                       'MAGNETAR_MMAP_KIB', 'MAGNETAR_VERIFY_REPEAT', 'MAGNETAR_TIMING',
                       'MAGNETAR_RSS', 'CARGO_TARGET_DIR'] if k in os.environ}}

    def command(argv, name, cwd=root, reject=False):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.perf_counter_ns()
        with (out / (name + '.log')).open('w') as log:
            code, expired = wait_bounded(argv, cwd, log, args.timeout)
        elapsed = time.perf_counter_ns() - start
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = {'argv': list(map(str, argv)), 'exit': code, 'wall_ns': elapsed,
               'user_s': after.ru_utime - before.ru_utime,
               'system_s': after.ru_stime - before.ru_stime,
               'deadline_expired': expired, 'log': name + '.log'}
        receipt['commands'].append(row)
        if expired:
            raise subprocess.TimeoutExpired(argv, args.timeout)
        if reject:
            if code <= 0:
                raise ControlFailure(f'{name}: expected clean rejection, got{code}')
        elif code != 0:
            error = f'{name}: native command exit{code}'
            if Path(argv[0]).name == 'magnetar-verify':
                raise ControlFailure(error)
            raise ValueError(error)
        return row

    try:
        receipt['source_commit'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        receipt['tracked_diff_sha256'] = hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD', '--'], cwd=root)).hexdigest()
        receipt['manifest'] = json.loads((root / 'magnetar.json').read_text())
        receipt['manifest_sha256'] = digest(root / 'magnetar.json')
        command(['cargo', 'build', '--release', '--offline', '--locked'], 'build')
        target = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')).resolve()
        bins = target / 'release'
        instrument = out / 'audit-native-cycles'
        command(['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
                 '-L', 'dependency=' + str(bins / 'deps'), '--extern', 'mvm=' + str(bins / 'libmvm.rlib'),
                 '--extern', 'normalize=' + str(bins / 'libnormalize.rlib'),
                 str(root / 'scripts/audit-native-cycles.rs'), '-o', str(instrument)], 'compile-instrument')
        case_file = args.cases.resolve()
        specs = json.loads(case_file.read_text())
        if set(specs) != {'12', '14', '20'}:
            raise ValueError('all three cases12,14,20 required; omitted rungs are UNKNOWN')
        receipt['case_file_sha256'] = digest(case_file)
        receipt['binary_hashes'] = {name: digest(bins / name) for name in ['magnetar-prove', 'magnetar-preprocess', 'magnetar-verify']}
        receipt['instrument_source_sha256'] = digest(root / 'scripts/audit-native-cycles.rs')
        shared_seed = None
        for power in [12, 14, 20]:
            paths = {key: (case_file.parent / specs[str(power)][key]).resolve()
                     for key in ['program', 'seed', 'vk', 'proof', 'public']}
            seed = paths['seed'].read_bytes()
            if len(seed) != 32 or (shared_seed is not None and shared_seed != seed):
                raise ValueError('each rung requires the exact same32-byte public input')
            shared_seed = seed
            public = json.loads(paths['public'].read_text())
            if public['program'] != digest(paths['program']):
                raise ValueError('public program identity differs from executed ELF')
            header = framing(paths['proof'].read_bytes())
            name = f'execution-{power}'
            command([str(instrument), str(paths['program']), str(paths['seed']), str(1 << power)], name)
            execution = json.loads((out / (name + '.log')).read_text())
            executed_case(power, header, public, seed, execution)
            receipt['cases'][str(power)] = {'paths': {k: str(v) for k,v in paths.items()},
                'sha256': {k: digest(v) for k,v in paths.items()}, 'header': header,
                'execution': execution, 'proof_bytes': paths['proof'].stat().st_size}
        # Each command is a separate process; the OS cache is uncontrolled.
        # No warm-repeat measurement or printed marker determines acceptance.
        if os.environ.get('MAGNETAR_VERIFY_REPEAT', '1') != '1':
            raise ValueError('cold process measurement requires MAGNETAR_VERIFY_REPEAT unset or1')
        for iteration in range(args.runs + 1):
            for power in ([12, 20] if iteration % 2 == 0 else [20, 12]):
                paths = receipt['cases'][str(power)]['paths']
                row = command([str(bins / 'magnetar-verify'), '--vk', paths['vk'], '--cycles', str(1 << power),
                               '--proof', paths['proof'], '--public', paths['public']], f'verify-{iteration}-{power}', out)
                if iteration:
                    receipt['samples'].append(dict(row, power=power))
        # e14 is also cryptographically verified before its byte ratio counts.
        p14 = receipt['cases']['14']['paths']
        command([str(bins / 'magnetar-verify'), '--vk', p14['vk'], '--cycles', str(1 << 14),
                 '--proof', p14['proof'], '--public', p14['public']], 'verify-14', out)
        # Exercise the same native verifier on the measured proofs, beyond
        # merely counting printed ACCEPT lines. Signal termination is failure.
        for power in [12, 20]:
            paths = receipt['cases'][str(power)]['paths']
            argv = [str(bins / 'magnetar-verify'), '--vk', paths['vk'], '--cycles', str(1 << power)]
            data = bytearray(Path(paths['proof']).read_bytes())
            for position in [16, len(data) // 2, len(data) - 1]:
                bad = data.copy()
                bad[position] ^= 1
                bad_file = out / f'flip-{power}-{position}.bin'
                bad_file.write_bytes(bad)
                command(argv + ['--proof', str(bad_file), '--public', paths['public']],
                        f'reject-flip-{power}-{position}', out, reject=True)
            public = json.loads(Path(paths['public']).read_text())
            public['output'] = ('00' if public['output'][:2] != '00' else '01') + public['output'][2:]
            bad_public = out / f'bad-public-{power}.json'
            bad_public.write_text(json.dumps(public) + '\n')
            command(argv + ['--proof', paths['proof'], '--public', str(bad_public)],
                    f'reject-output-{power}', out, reject=True)
            other_key = receipt['cases']['14']['paths']['vk']
            command([str(bins / 'magnetar-verify'), '--vk', other_key, '--cycles', str(1 << power),
                     '--proof', paths['proof'], '--public', paths['public']],
                    f'reject-cross-key-{power}', out, reject=True)
        medians = {str(p): statistics.median(r['wall_ns'] for r in receipt['samples'] if r['power'] == p) for p in [12,20]}
        ratio = medians['20'] / medians['12']
        size_ratio = receipt['cases']['14']['proof_bytes'] / receipt['cases']['12']['proof_bytes']
        if not all(math.isfinite(x) and x > 0 for x in [*medians.values(), ratio, size_ratio]):
            raise ValueError('missing/nonfinite/nonpositive growth measurement')
        receipt.update(status='PASS' if ratio <= 8 and size_ratio <= 2 else 'FAIL',
                       median_cold_wall_ns=medians, verifier_ratio=ratio, proof_size_ratio=size_ratio)
    except ControlFailure as error:
        receipt.update(status='FAIL', error=str(error))
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        receipt['error'] = str(error)
    finally:
        receipt['hardware_after'] = hardware()
        (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('GROWTH_DIAGNOSTIC ' + receipt['status'] + ' ' + str(out / 'receipt.json'))
    if receipt['status'] != 'PASS':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
