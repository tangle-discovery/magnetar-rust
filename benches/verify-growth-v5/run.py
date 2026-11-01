#!/usr/bin/env python3
"""Matched v5 ladder, preserving whole-process and API timer boundaries.

Prepare proposes e20 identity without proving. Prove e20 only with a fresh,
source-specific root ownership receipt. Existing launch/proof is never repeated.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import time
from assess import assess, calibrate

ROOT = Path(__file__).resolve().parents[2]
OLD = ROOT / 'artifacts/verify-growth-d/ladder/current-b8e9cef'
SEED = '6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01'
ENV = dict(os.environ, RAYON_NUM_THREADS='8', MAGNETAR_VERIFY_REPEAT='1')
for name in ['MAGNETAR_TIMING', 'MAGNETAR_MOSAIC_DEBUG', 'RUSTC_WRAPPER']:
    ENV.pop(name, None)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def write(p, x):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(x, indent=2) + '\n')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def quota():
    return {n: (Path('/sys/fs/cgroup') / n).read_text().strip()
            for n in ['cpu.max', 'memory.max', 'cpuset.cpus.effective']}


def measure(out, argv, label, cwd=None, forbidden=None):
    cwd = Path(cwd or ROOT).resolve()
    argv = [str(x) for x in argv]
    cmd = [str(out / 'jailer'), argv[0], str(cwd) if forbidden else '-',
           str(forbidden or '-'), *argv]
    log = cwd / (label + '.log')
    start = time.perf_counter_ns()
    with log.open('w') as f:
        p = subprocess.run(cmd, cwd=cwd, env=ENV, stdout=f, stderr=subprocess.STDOUT)
    text = log.read_text()
    m = re.search(r'NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)', text)
    assert m, (label, text)
    if forbidden:
        assert 'LANDLOCK_PROGRAM_READ_DENIED' in text
    row = {'argv': argv, 'launcher_argv': cmd, 'cwd': str(cwd), 'exit': p.returncode,
           'wall_s': int(m[1]) / 1e9, 'cpu_s': float(m[2]) + float(m[3]),
           'user_s': float(m[2]), 'system_s': float(m[3]), 'rss_kib': int(m[4]),
           'outer_wall_s': (time.perf_counter_ns() - start) / 1e9,
           'resource_scope': 'native child whole lifetime including exec/loading/I/O/decoding/verification; Linux wait4 high-water RSS',
           'landlock_program_read_denied': bool(forbidden), 'log_sha256': sha(log),
           'quota': quota(), 'environment': {n: ENV.get(n) for n in ['RAYON_NUM_THREADS', 'MAGNETAR_VERIFY_REPEAT', 'MAGNETAR_TIMING']}}
    write(cwd / (label + '.json'), row)
    return row, text


def prepare(out, source):
    assert not git('diff', source, '--', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo')
    # The integrated source must include the v5 total-PCS module and transcript.
    assert 'total::' in (ROOT / 'crates/mprove/src/c3.rs').read_text()
    for name, marker in [('selfcheck.log', 'PASS=14 FAIL=0 SKIP=0'),
                         ('current-binding.log', 'NATIVE_CURRENT_BINDING_PASS'),
                         ('fips.log', 'FIPS_GUESTS_PASS cases=34 failed=0')]:
        assert marker in (out / name).read_text(), name
    bins = out / 'frozen-bin'; bins.mkdir(exist_ok=True)
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        p = bins / name
        if p.exists():
            assert sha(p) == sha(ROOT / 'target/release' / name)
        else:
            shutil.copy2(ROOT / 'target/release' / name, p)
    for name in ['verify-growth-v5', 'verify-growth-trace']:
        shutil.copy2(ROOT / 'benches/verify-growth-v5/target/release' / name, bins / name)
    subprocess.run(['gcc', '-O2', '-Wall', '-Wextra', str(ROOT / 'benches/verify-growth-v5/jailer.c'), '-o', str(out / 'jailer')], check=True)
    (out / 'input.bin').write_bytes(bytes.fromhex(SEED))
    files = git('ls-files', 'crates', 'vendor', '.cargo', 'Cargo.toml', 'Cargo.lock', 'magnetar.json').splitlines()
    identity = {'source': source, 'crates_tree': git('rev-parse', source + ':crates'),
        'source_hashes': {p: sha(ROOT / p) for p in files if (ROOT / p).is_file()},
        'binaries': {p.name: sha(p) for p in bins.iterdir()}, 'compiler': subprocess.check_output(['rustc', '-vV'], text=True),
        'cargo': subprocess.check_output(['cargo', '-V'], text=True).strip(), 'seed_hex': SEED,
        'hostname': os.uname().nodename, 'quota': quota(), 'affinity': sorted(os.sched_getaffinity(0)),
        'cpu_model': next(line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')),
        'native_session': '01a19755-081d-7f31-9c68-7c3f095d2105', 'configured_sandbox': 'sandbox-9a400ae69606',
        'materialization_receipt': 'UNKNOWN', 'full_system_bits': 0,
        'parameter_hashes': {p: sha(ROOT / p) for p in ['magnetar.json', 'crates/mpcs/src/params.rs']},
        'build_environment': {n: os.environ.get(n) for n in ['RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'CARGO_TARGET_DIR']}}
    identity['helper_source_hashes'] = {
        str(p.relative_to(ROOT)): sha(p) for p in (ROOT / 'benches/verify-growth-v5').rglob('*')
        if p.is_file() and 'target' not in p.parts and '__pycache__' not in p.parts}
    identity['prover_selectors'] = {n: ENV.get(n) for n in
        ['MAGNETAR_TAPE_LEGACY', 'MAGNETAR_SPARSE_OUTER', 'MAGNETAR_THREADS', 'RAYON_NUM_THREADS']}
    write(out / 'identity.json', identity)
    adapter_spec = importlib.util.spec_from_file_location('qemu_reference', ROOT / 'artifacts/reference-rv64i/qemu_abi.py')
    adapter = importlib.util.module_from_spec(adapter_spec); adapter_spec.loader.exec_module(adapter)
    for k in [12, 14, 16, 18, 20]:
        dest = out / f'e{k}'; dest.mkdir(exist_ok=True)
        shutil.copy2(OLD / f'e{k}/guest.elf', dest / 'guest.elf')
        # Existing guest compilation is retained with exact provenance; no protocol v4 proof reused.
        shutil.copy2(OLD / f'e{k}/compile-0.log', dest / 'retained-guest-compile.log')
        p = subprocess.run([str(bins / 'verify-growth-trace'), str(dest / 'guest.elf'), str(out / 'input.bin'), str(1 << k)], text=True, capture_output=True, check=True, env=ENV)
        (dest / 'trace.log').write_text(p.stderr + p.stdout)
        trace = json.loads(p.stdout)
        assert trace['requested_cycles'] == trace['T'] == 1 << k
        assert trace['active_micro_rows'] == trace['retired'] and trace['halted_rows'] <= 8
        write(dest / 'trace.json', trace)
        output, ecalls = adapter.execute(dest / 'guest.elf', bytes.fromhex(SEED), dest / 'qemu-rsp.jsonl')
        assert output.hex() == trace['output']
        write(dest / 'qemu.json', {'engine_sha256': sha(adapter.engine_path()), 'adapter_sha256': sha(ROOT / 'artifacts/reference-rv64i/qemu_abi.py'),
            'elf_sha256': sha(dest / 'guest.elf'), 'seed_hex': SEED, 'output_hex': output.hex(), 'ecalls': ecalls})
    trace = json.loads((out / 'e20/trace.json').read_text())
    proposal = {'decision': 'proposed-awaiting-root-source-specific-ownership', 'owner': 'ladder-d-v5',
        'source': source, 'seed_hex': SEED, 'elf_sha256': sha(out / 'e20/guest.elf'),
        'prover_sha256': sha(bins / 'magnetar-prove'), 'verifier_sha256': sha(bins / 'magnetar-verify'),
        'iterations': 209709, 'requested_cycles': 1 << 20, 'T': trace['T'],
        'retired': trace['retired'], 'halted_rows': trace['halted_rows'], 'output_hex': trace['output'],
        'compiler': identity['compiler'], 'quota': quota(), 'prove_launch_count': 0}
    write(out / 'e20-proposal.json', proposal)
    print('V5_PREPARE_GATES_PASS e20 proposed; no e20 proving launched', flush=True)


def rung(out, source, k, owner=None, verify_only=False):
    frozen = json.loads((out / 'identity.json').read_text()); assert frozen['source'] == source
    assert not git('diff', source, '--', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo')
    bins = out / 'frozen-bin'
    for name, digest in frozen['binaries'].items(): assert sha(bins / name) == digest
    dest = out / f'e{k}'
    trace = json.loads((dest / 'trace.json').read_text())
    if not verify_only:
        assert not (dest / 'proof.bin').exists(), 'proof retained; use --verify-only'
        if k == 20:
            assert owner is not None, 'fresh root v5 ownership receipt required'
            receipt = json.loads(owner.read_text())
            proposal = json.loads((out / 'e20-proposal.json').read_text())
            assert receipt['decision'] == 'authorized' and receipt['owner'] == proposal['owner']
            for key in ['source', 'seed_hex', 'elf_sha256', 'prover_sha256', 'verifier_sha256', 'retired', 'halted_rows', 'output_hex']:
                assert receipt[key] == proposal[key], key
        pp, _ = measure(out, [bins / 'magnetar-preprocess', '--program', dest / 'guest.elf', '--vk', dest / 'vk.bin'], 'preprocess', cwd=dest)
        assert pp['exit'] == 0 and (dest / 'vk.bin').stat().st_size <= 4096
        cmd = [bins / 'magnetar-prove', '--program', dest / 'guest.elf', '--input', out / 'input.bin', '--cycles', str(1 << k), '--proof', dest / 'proof.bin', '--public', dest / 'public.json']
        with (dest / 'prove-started.json').open('x') as f:
            json.dump({'source': source, 'argv': [str(x) for x in cmd], 'time': time.time(), 'owner_receipt_sha256': sha(owner) if owner else None}, f)
            f.flush(); os.fsync(f.fileno())
        result, _ = measure(out, cmd, 'prove', cwd=dest); assert result['exit'] == 0
    jail = dest / 'verify-inputs'; jail.mkdir(exist_ok=True)
    for name in ['proof.bin', 'vk.bin', 'public.json']:
        shutil.copy2(dest / name, jail / name)
    assert json.loads((dest / 'public.json').read_text())['output'] == trace['output']
    proof = bytearray((dest / 'proof.bin').read_bytes()); proof[len(proof) // 2] ^= 1
    (jail / 'wrong-proof.bin').write_bytes(proof)
    public = json.loads((dest / 'public.json').read_text()); output = bytearray.fromhex(public['output']); output[0] ^= 1; public['output'] = output.hex()
    write(jail / 'wrong-public.json', public)
    other, _ = measure(out, [bins / 'magnetar-preprocess', '--program', ROOT / 'guests/hot-cell-increment.elf', '--vk', jail / 'wrong-key.bin'], 'other-preprocess', cwd=dest); assert other['exit'] == 0
    shutil.copy2(OLD / f'e{k}/proof.bin', jail / 'v4-proof.bin')
    base = ['--vk', 'vk.bin', '--cycles', str(1 << k), '--proof', 'proof.bin', '--public', 'public.json']
    cases = [('honest', None, None), ('wrong-proof', '--proof', 'wrong-proof.bin'), ('wrong-public', '--public', 'wrong-public.json'),
             ('wrong-key', '--vk', 'wrong-key.bin'), ('wrong-request', '--cycles', str((1 << k) - 1)), ('v4-proof', '--proof', 'v4-proof.bin')]
    result = {'source': source, 'trace': trace, 'k': k, 'identity_sha256': sha(out / 'identity.json'),
        'proof_bytes': (dest / 'proof.bin').stat().st_size, 'vk_bytes': (dest / 'vk.bin').stat().st_size,
        'hashes': {name: sha(dest / name) for name in ['proof.bin', 'public.json', 'vk.bin', 'guest.elf']},
        'control_hashes': {p.name: sha(p) for p in jail.iterdir() if p.suffix in ['.bin', '.json'] and '-process-' not in p.name and '-helper' not in p.name},
        'v4_control_origin': {'source': 'b8e9cefd5ce1e19292b0fddebd61926eec734092',
            'evidence_commit': '1dc3be4180a789766c34284ded2738703703e6f7'},
        'other_program_elf_sha256': sha(ROOT / 'guests/hot-cell-increment.elf'),
        'cases': {}, 'full_system_bits': 0}
    for label, flag, value in cases:
        flags = list(base)
        if flag: flags[flags.index(flag) + 1] = value
        trials = []
        for run in range(4):
            row, log = measure(out, [bins / 'magnetar-verify', *flags], label + f'-process-{run}', cwd=jail, forbidden=dest / 'guest.elf')
            assert row['exit'] == (0 if label == 'honest' else 1), (label, log)
            assert ('ACCEPT' if label == 'honest' else 'magnetar-verify: REJECT') in log
            trials.append(row)
        row, log = measure(out, [bins / 'verify-growth-v5', *flags], label + '-helper', cwd=jail, forbidden=dest / 'guest.elf')
        assert row['exit'] == (0 if label == 'honest' else 1)
        core = assess(log, label == 'honest')
        result['cases'][label] = {'whole_process': {'warmup': trials[0], 'trials': trials[1:],
            'median': {key: statistics.median(t[key] for t in trials[1:]) for key in ['wall_s', 'cpu_s', 'rss_kib']}},
            'compact_boundary': core, 'helper_process': row}
        if label == 'honest': write(dest / 'helper-calibration.json', calibrate(log))
    result['status'] = 'MATCHED_SOURCE_HONEST_AND_REJECTIONS_COMPLETE'
    write(dest / 'receipt.json', result)
    print(f'e{k}: v5 honest/rejections PASS; process and API metrics retained separately', flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, default=ROOT / 'artifacts/verify-growth-d/ladder/joint-v5')
    ap.add_argument('--source', required=True)
    ap.add_argument('--prepare-only', action='store_true')
    ap.add_argument('--verify-only', action='store_true')
    ap.add_argument('--points', type=int, nargs='+', choices=[12, 14, 16, 18, 20], default=[12, 14, 16, 18])
    ap.add_argument('--ownership-receipt', type=Path)
    args = ap.parse_args(); args.source = git('rev-parse', args.source)
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=True)
    if args.prepare_only: prepare(out, args.source)
    else:
        for k in args.points: rung(out, args.source, k, args.ownership_receipt, args.verify_only)
