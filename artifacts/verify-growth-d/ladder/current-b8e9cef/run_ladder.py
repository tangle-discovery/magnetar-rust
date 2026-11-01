#!/usr/bin/env python3
"""Source-frozen genuine-trace ladder. Never claims a missing rung or receipt.

All native timings use wait4; RSS is the Linux kernel process high-water mark.
Verification uses Landlock read/execute restrictions, with a denial canary.
The e20 prover is gated on a separately supplied ownership receipt.
"""
import argparse
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import time

OUT = Path(__file__).resolve().parent
ROOT = next(p for p in OUT.parents if (p / 'Cargo.toml').exists())
SOURCE = 'b8e9cefd5ce1e19292b0fddebd61926eec734092'
SEED = '6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01'
ENV = dict(os.environ, RAYON_NUM_THREADS='8', MAGNETAR_VERIFY_REPEAT='1')
ENV.pop('MAGNETAR_TIMING', None)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def write(p, data):
    p.write_text(json.dumps(data, indent=2) + '\n')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def quota():
    return {n: (Path('/sys/fs/cgroup') / n).read_text().strip()
            for n in ['cpu.max', 'memory.max', 'cpuset.cpus.effective']}


class Rule(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]


def confine(allowed):
    lib = ctypes.CDLL(None, use_errno=True)
    handled = ctypes.c_uint64(1 | 4 | 8)  # EXECUTE, READ_FILE, READ_DIR
    fd = lib.syscall(444, ctypes.byref(handled), ctypes.sizeof(handled), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'landlock_create_ruleset')
    try:
        for path in allowed:
            path = Path(path).resolve()
            if not path.exists():
                continue
            parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = Rule(1 | 4 | (8 if path.is_dir() else 0), parent)
                if lib.syscall(445, fd, 1, ctypes.byref(rule), 0) < 0:
                    raise OSError(ctypes.get_errno(), 'landlock_add_rule ' + str(path))
            finally:
                os.close(parent)
        if lib.prctl(38, 1, 0, 0, 0) < 0:  # PR_SET_NO_NEW_PRIVS
            raise OSError(ctypes.get_errno(), 'PR_SET_NO_NEW_PRIVS')
        if lib.syscall(446, fd, 0) < 0:
            raise OSError(ctypes.get_errno(), 'landlock_restrict_self')
    finally:
        os.close(fd)


def allowlist(jail, binary):
    return [jail, binary, '/usr/lib', '/usr/lib64', '/lib', '/lib64',
            '/etc/ld.so.cache', '/proc/cpuinfo', '/dev/null', '/dev/urandom']


def jail_canary(jail, binary, forbidden):
    rd, wr = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(rd)
        try:
            confine(allowlist(jail, binary))
            assert (jail / 'proof.bin').read_bytes()
            try:
                Path(forbidden).read_bytes()
            except PermissionError as e:
                assert e.errno == errno.EACCES
                os.write(wr, b'LANDLOCK_ALLOWED_PROOF_DENIED_PROGRAM')
            else:
                raise AssertionError('program remained readable')
        except BaseException as e:
            os.write(wr, str(e).encode())
        os._exit(0)
    os.close(wr)
    result = os.read(rd, 4096).decode()
    os.close(rd)
    os.waitpid(child, 0)
    assert result == 'LANDLOCK_ALLOWED_PROOF_DENIED_PROGRAM', result
    return result


def measure(argv, prefix, cwd=ROOT, allowed=None, env=None):
    # Native launcher avoids inheriting the Python parent's RSS high-water mark.
    original_argv = [str(x) for x in argv]
    if allowed:
        argv = [OUT / 'jailer', argv[0], cwd, Path(cwd).parent / 'guest.elf', *argv]
    with prefix.with_suffix('.log').open('w') as log:
        t0 = time.perf_counter_ns()
        p = subprocess.Popen([str(x) for x in argv], cwd=cwd, env=env or ENV,
                             stdout=log, stderr=subprocess.STDOUT)
        _, status, use = os.wait4(p.pid, 0)
        wall = (time.perf_counter_ns() - t0) / 1e9
        p.returncode = os.waitstatus_to_exitcode(status)
    row = {'argv': [str(x) for x in argv], 'cwd': str(cwd), 'exit': p.returncode,
           'verifier_argv': original_argv if allowed else None,
           'wall_s': wall, 'user_s': use.ru_utime, 'system_s': use.ru_stime,
           'cpu_s': use.ru_utime + use.ru_stime, 'rss_kib': use.ru_maxrss,
           'quota': quota(), 'environment': {k: (env or ENV).get(k) for k in
                 ['RAYON_NUM_THREADS', 'MAGNETAR_VERIFY_REPEAT', 'MAGNETAR_TIMING']},
           'landlock': bool(allowed)}
    if allowed:
        logtext = prefix.with_suffix('.log').read_text()
        assert 'LANDLOCK_PROGRAM_READ_DENIED' in logtext
        native = re.search(r'NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)', logtext)
        assert native, 'native resource receipt missing'
        row['outer_python_wait4'] = {key: row[key] for key in ['wall_s', 'user_s', 'system_s', 'cpu_s', 'rss_kib']}
        row.update(wall_s=int(native[1])/1e9, user_s=float(native[2]), system_s=float(native[3]),
                   cpu_s=float(native[2])+float(native[3]), rss_kib=int(native[4]),
                   resource_scope='verifier child forked from native launcher after confinement; outer scope retained',
                   jailer_sha256=sha(OUT / 'jailer'), jailer_source_sha256=sha(OUT / 'jailer.c'))
    write(prefix.with_suffix('.json'), row)
    return row


def freeze():
    assert not git('diff', SOURCE, '--', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo')
    bins = OUT / 'frozen-bin'
    bins.mkdir(exist_ok=True)
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        dest = bins / name
        current = ROOT / 'target/release' / name
        if dest.exists():
            assert sha(dest) == sha(current), 'release binary changed: ' + name
        else:
            shutil.copy2(current, dest)
    protocol_files = [p for p in git('ls-files', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo').splitlines()
                      if (ROOT / p).is_file()]
    r = {'protocol_source_commit': SOURCE, 'evidence_head_at_freeze': git('rev-parse', 'HEAD'),
         'source_tree': git('rev-parse', SOURCE + '^{tree}'),
         'crates_tree': git('rev-parse', SOURCE + ':crates'),
         'rustc': subprocess.check_output(['rustc', '-vV'], text=True),
         'cargo': subprocess.check_output(['cargo', '-V'], text=True).strip(),
         'binary_hashes': {p.name: sha(p) for p in bins.iterdir()},
         'source_hashes': {p: sha(ROOT / p) for p in protocol_files},
         'quota': quota(), 'seed_hex': SEED, 'input_sha256': sha(OUT / 'input.bin'),
         'environment': {k: os.environ.get(k) for k in ['RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS',
                         'RUSTC_WRAPPER', 'CARGO_TARGET_DIR', 'CARGO_HOME', 'RUSTUP_HOME']}}
    if (OUT / 'freeze.json').exists():
        old = json.loads((OUT / 'freeze.json').read_text())
        for key in ['protocol_source_commit', 'binary_hashes', 'source_hashes', 'seed_hex', 'quota']:
            assert old[key] == r[key], 'freeze changed: ' + key
    else:
        write(OUT / 'freeze.json', r)
    return bins, r


def reference(elf, seed, dest, expected):
    spec = importlib.util.spec_from_file_location('ladder_qemu', ROOT / 'artifacts/reference-rv64i/qemu_abi.py')
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    output, ecalls = adapter.execute(elf, seed, dest / 'qemu-rsp.jsonl')
    row = {'output_hex': output.hex(), 'ecalls': ecalls, 'seed_hex': seed.hex(), 'elf_sha256': sha(elf)}
    assert row['output_hex'] == expected, row
    row['adapter_sha256'] = sha(ROOT / 'artifacts/reference-rv64i/qemu_abi.py')
    row['engine_sha256'] = sha(adapter.engine_path())
    write(dest / 'qemu.json', row)
    return row


def rung(k, bins, frozen, owner):
    dest = OUT / f'e{k}'
    dest.mkdir(exist_ok=True)
    trace = json.loads((dest / 'trace.json').read_text())
    assert trace['requested_cycles'] == 1 << k == trace['T']
    assert trace['halted_rows'] <= 8 and trace['active_micro_rows'] == trace['retired']
    elf = dest / 'guest.elf'
    r = {'k': k, 'source': SOURCE, 'frozen_binary_hashes': frozen['binary_hashes'],
         'seed_hex': SEED, 'elf_sha256': sha(elf), 'trace': trace, 'status': 'INCOMPLETE',
         'hardware_identity': 'identity.json and cpuinfo.txt', 'quota': quota()}
    if k == 20:
        assert owner is not None, 'e20 owner remains unsettled; no duplicate proving allowed'
        decision = json.loads(owner.read_text())
        assert decision['owner'] == 'ladder-d' and decision['decision'] == 'authorized'
        for key, value in [('source', SOURCE), ('seed_hex', SEED), ('elf_sha256', sha(elf))]:
            assert decision[key] == value
        for key, value in [('prover_sha256', sha(bins / 'magnetar-prove')),
                           ('verifier_sha256', sha(bins / 'magnetar-verify')),
                           ('retired', trace['retired']), ('halted_rows', trace['halted_rows']),
                           ('output_hex', trace['output'])]:
            assert decision[key] == value, key
        r['ownership_receipt'] = decision
    write(dest / 'receipt.json', r)
    r['independent_qemu'] = reference(elf, bytes.fromhex(SEED), dest, trace['output'])
    cmd = [bins / 'magnetar-preprocess', '--program', elf, '--vk', dest / 'vk.bin']
    r['preprocess'] = measure(cmd, dest / 'preprocess')
    assert r['preprocess']['exit'] == 0
    assert (dest / 'vk.bin').stat().st_size <= 4096
    cmd = [bins / 'magnetar-prove', '--program', elf, '--input', OUT / 'input.bin',
           '--cycles', str(1 << k), '--proof', dest / 'proof.bin', '--public', dest / 'public.json']
    assert not (dest / 'proof.bin').exists(), 'existing proof retained; use --verify-only'
    if k == 20:
        # Exclusive durable launch receipt survives transport loss, even before
        # the prover writes proof.bin. A started proof must never be duplicated.
        with (dest / 'prove-started.json').open('x') as start:
            json.dump({'argv': [str(x) for x in cmd], 'launcher_pid': os.getpid(),
                       'unix_time': time.time(), 'identity_sha256': sha(OUT / 'identity.json'),
                       'ownership_receipt_sha256': sha(owner)}, start, indent=2)
            start.flush()
            os.fsync(start.fileno())
    r['prove'] = measure(cmd, dest / 'prove')
    write(dest / 'receipt.json', r)
    assert r['prove']['exit'] == 0
    return verify(k, bins, r)


def verify(k, bins, r):
    dest = OUT / f'e{k}'
    trace = r['trace']
    r['quota'] = quota()
    r['verification_identity_sha256'] = sha(OUT / 'identity.json')
    r['verification_native_session'] = os.environ.get('CODEX_SESSION_ID', 'UNKNOWN')
    p = (dest / 'proof.bin').read_bytes()
    assert p[:4] == b'MAGP'
    assert struct.unpack_from('<II', p, 8) == (k, trace['retired'])
    assert json.loads((dest / 'public.json').read_text())['output'] == trace['output']
    jail = dest / 'verify-inputs'
    jail.mkdir(exist_ok=True)
    for name in ['proof.bin', 'public.json', 'vk.bin']:
        shutil.copyfile(dest / name, jail / name)
    changed = bytearray(p)
    changed[len(changed) // 2] ^= 1
    (jail / 'modified-proof.bin').write_bytes(changed)
    public = json.loads((dest / 'public.json').read_text())
    b = bytearray.fromhex(public['output']); b[0] ^= 1; public['output'] = b.hex()
    write(jail / 'modified-public.json', public)
    other_key = OUT / 'other-program-vk.bin'
    if not other_key.exists():
        cmd = [bins / 'magnetar-preprocess', '--program', ROOT / 'guests/hot-cell-increment.elf', '--vk', other_key]
        assert measure(cmd, OUT / 'other-preprocess')['exit'] == 0
    shutil.copyfile(other_key, jail / 'other-vk.bin')
    binary = bins / 'magnetar-verify'
    allowed = allowlist(jail, binary)
    r['landlock_canary'] = jail_canary(jail, binary, dest / 'guest.elf')
    r['landlock_allowed_paths'] = [str(x) for x in allowed]
    r['program_absence'] = 'kernel denies program reads; verifier directory contains only key/proof/public variants'
    base = [binary, '--vk', 'vk.bin', '--cycles', str(1 << k), '--proof', 'proof.bin', '--public', 'public.json']
    warm = measure(base, dest / 'verify-warmup', cwd=jail, allowed=allowed)
    assert warm['exit'] == 0
    trials = [measure(base, dest / f'verify-trial-{i}', cwd=jail, allowed=allowed) for i in range(1, 4)]
    assert all(t['exit'] == 0 for t in trials)
    r['honest'] = {'warmup': warm, 'trials': trials, 'medians': {
        key: statistics.median(t[key] for t in trials) for key in ['wall_s', 'cpu_s', 'rss_kib']}}
    # Separate internal repeat measurement; only wall is available per repetition.
    core = measure(base, dest / 'verify-core-warm', cwd=jail, allowed=allowed,
                   env=dict(ENV, MAGNETAR_VERIFY_REPEAT='4'))
    times = re.findall(r'\[verify-warm\] run (\d+)/4 ([0-9.]+) ms ACCEPT',
                       (dest / 'verify-core-warm.log').read_text())
    assert core['exit'] == 0 and len(times) == 4
    r['internal_wall_ms'] = {'warmup': float(times[0][1]), 'trials': [float(t[1]) for t in times[1:]],
                             'median': statistics.median(float(t[1]) for t in times[1:]),
                             'cpu_rss_scope': 'whole repeated process only; see verify-core-warm.json'}
    negatives = {}
    for label, changes in [('modified-proof', {6: 'modified-proof.bin'}),
                           ('modified-public', {8: 'modified-public.json'}),
                           ('different-key', {2: 'other-vk.bin'}),
                           ('different-request', {4: str((1 << k) - 1)})]:
        argv = list(base)
        for index, value in changes.items():
            argv[index] = value
        warm = measure(argv, dest / (label + '-warmup'), cwd=jail, allowed=allowed)
        trials = [measure(argv, dest / (label + f'-trial-{i}'), cwd=jail, allowed=allowed)
                  for i in range(1, 4)]
        for measurement, suffix in [(warm, '-warmup')] + list(zip(trials, [f'-trial-{i}' for i in range(1, 4)])):
            text = (dest / (label + suffix + '.log')).read_text()
            assert measurement['exit'] == 1 and 'magnetar-verify: REJECT' in text, (label, measurement, text)
            measurement['reason'] = text.strip()
        obs = dict(trials[-1])
        obs.update(warmup=warm, trials=trials, medians={
            key: statistics.median(t[key] for t in trials) for key in ['wall_s', 'cpu_s', 'rss_kib']})
        negatives[label] = obs
    r['rejection'] = negatives
    r['proof_bytes'] = len(p)
    r['vk_bytes'] = (dest / 'vk.bin').stat().st_size
    r['hashes'] = {name: sha(dest / name) for name in ['proof.bin', 'public.json', 'vk.bin', 'guest.elf', 'trace.json']}
    assert r['hashes']['proof.bin'] == sha(jail / 'proof.bin')
    r['status'] = 'NATIVE_HONEST_AND_REJECTION_COMPLETE'
    r['security_bits_established'] = 0
    write(dest / 'receipt.json', r)
    print(f'e{k}: retired={trace["retired"]}; T={trace["T"]}; halted_rows={trace["halted_rows"]}; honest=PASS; rejection=PASS; '
          f'verify_wall_s={r["honest"]["medians"]["wall_s"]:.6f}; proof_bytes={len(p)}', flush=True)
    return r


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--points', nargs='+', type=int, choices=[12, 14, 16, 18, 20], default=[12, 14, 16, 18])
    parser.add_argument('--ownership-receipt', type=Path)
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--freeze-only', action='store_true')
    args = parser.parse_args()
    bins, frozen = freeze()
    if args.freeze_only:
        print('CURRENT_SOURCE_BINARY_FREEZE_PASS')
        return
    for k in args.points:
        if args.verify_only:
            r = json.loads((OUT / f'e{k}/receipt.json').read_text())
            verify(k, bins, r)
        else:
            rung(k, bins, frozen, args.ownership_receipt)


if __name__ == '__main__':
    main()
