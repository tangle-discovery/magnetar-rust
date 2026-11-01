#!/usr/bin/env python3
"""Recheck the exact terminal repair source and the independent diagnostic.

Run directly, or extract this page's Python block at the Knowledge store root.
Uses an existing exact-source worktree when TERMINAL_REVIEW_SOURCE is set;
otherwise makes an isolated worktree of the retained target from repo/.
"""
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import tempfile
import time

TARGET = '442edfac066b3a0321770fbd220f60770e9b51fd'
PREFIX = Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/shout/terminal-review')
SEED = '4391b7e529d16fa38420c6de0b753fa9d1284769e3a0bc51f70d82c496b5a1e3'
EXPECTED = 'INDEPENDENT_TERMINAL_PASS honest=20 verification_rejects=200 wire_length_rejects=140 direct_mle=20 order_controls=24'


def file_hash(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    env = dict(os.environ)
    env.pop('RUSTC_WRAPPER', None)
    env.pop('CARGO_TARGET_DIR', None)
    env['PATH'] = env.get('PATH', '') + ':/opt/cache/cargo/bin:/home/agent/.cargo/bin'
    cargo = shutil.which('cargo', path=env['PATH'])
    rustc = shutil.which('rustc', path=env['PATH'])
    assert cargo and rustc, 'Install rustc/cargo 1.90.0 before this offline recheck'
    parent = Path(os.environ.get('TERMINAL_REVIEW_REPO', 'repo')).resolve()
    out = Path(os.environ.get('TERMINAL_REVIEW_OUT', tempfile.mkdtemp(prefix='terminal-review-', dir='.'))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if os.environ.get('TERMINAL_REVIEW_SOURCE'):
        root = Path(env['TERMINAL_REVIEW_SOURCE']).resolve()
    else:
        root = out / 'source'
        subprocess.run(['git', '-C', str(parent), 'worktree', 'add', '--detach', str(root), TARGET], check=True, env=env)
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() == TARGET
    assert not subprocess.check_output(['git', 'diff', '--name-only', '--', 'crates', 'scripts', 'Cargo.toml', 'Cargo.lock'], cwd=root, text=True).strip(), 'source must be exact target'
    def rust_source(name):
        source_page = PREFIX / (name+'.md')
        if source_page.exists():
            return source_page.read_text().split('```rust\n', 1)[1].rsplit('```', 1)[0].encode()
        return Path(__file__).with_name(name).read_bytes()
    source = rust_source('independent.rs')
    diagnostic = out / 'independent.rs'
    diagnostic.write_bytes(source)
    commands = []

    def run(argv, name, expected=None):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.monotonic()
        with (out / name).open('w') as log:
            result = subprocess.run(argv, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = dict(argv=argv, cwd=str(root), exit=result.returncode, log=name,
                   elapsed_s=time.monotonic()-start,
                   child_user_s=after.ru_utime-before.ru_utime, child_system_s=after.ru_stime-before.ru_stime)
        commands.append(row)
        text = (out / name).read_text()
        assert result.returncode == 0, row
        if expected:
            assert expected in text, (row, expected)
        return text

    run([cargo, 'build', '--release', '--offline', '--locked'], 'build.log')
    run([cargo, 'test', '--release', '--offline', '--locked', '-p', 'mpcs', '--test', 'terminal_binding_d', '--', '--nocapture'], 'native-terminal.log', 'TERMINAL_BINDING_HONEST=6 MODIFIED_REJECTED=30')
    run(['python3', 'scripts/check-terminal-model.py'], 'model.log', 'TERMINAL_MODEL_MATCH: 31 shapes')
    target = root / 'target/release'
    cmd = [rustc, '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency='+str(target/'deps')]
    for name in ['mpcs', 'mfield', 'mhash']:
        cmd += ['--extern', name+'='+str(target/('lib'+name+'.rlib'))]
    cmd += [str(diagnostic), '-o', str(out/'independent')]
    run(cmd, 'independent-compile.log')
    run([str(out/'independent')], 'independent.log', EXPECTED)
    run(['bash', 'scripts/selfcheck.sh'], 'selfcheck.log', 'PASS=14 FAIL=0 SKIP=0')
    run(['python3', 'scripts/check-current-binding.py', '--out', str(out/'current-binding'), '--seed', SEED], 'current-binding.log', 'NATIVE_CURRENT_BINDING_PASS')
    cycle_source = out/'cycles.rs'
    cycle_source.write_bytes(rust_source('cycles.rs'))
    run([rustc, '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency='+str(target/'deps'), '--extern', 'mvm='+str(target/'libmvm.rlib'), str(cycle_source), '-o', str(out/'cycles')], 'cycles-compile.log')
    cycle_output = run([str(out/'cycles'), str(root/'guests/fibonacci.elf'), str(out/'current-binding/input.bin')], 'cycles.log', 'FIBONACCI_NATIVE_RETIRED=123 requested=8192')
    proof_bytes = (out/'current-binding/proof.bin').read_bytes()
    log_t, retired = struct.unpack_from('<II', proof_bytes, 8)
    assert retired == 123 and log_t == 7
    cpu = Path('/proc/cpuinfo').read_text().split('\n\n', 1)[0]
    metadata = dict(source_commit=TARGET, diagnostic_sha256=hashlib.sha256(source).hexdigest(),
                    compiler=subprocess.check_output([rustc, '-vV'], env=env, text=True),
                    cargo=subprocess.check_output([cargo, '--version'], env=env, text=True),
                    hostname=os.uname().nodename, cpuinfo=cpu,
                    quota={n: Path('/sys/fs/cgroup', n).read_text().strip() for n in ['cpu.max', 'memory.max', 'cpuset.cpus.effective']},
                    commands=commands, workload='independent synthetic PCS contract plus native fibonacci current-binding; not paper performance',
                    synthetic_seeds=[67, 183], seed_hex=SEED, requested_cycles=8192,
                    native_retired=retired, padded_virtual_rows=1 << log_t,
                    proof_bytes=len(proof_bytes), cycle_receipt=cycle_output.strip(),
                    nativeSandboxID='sandbox-1e8409a7bfb0', native_identity_source='configured branch suffix; no independent platform query',
                    synthetic_cycles='Boolean domains 2^6, 2^8, 2^10, 2^13; no retired RV64I count',
                    full_system_security_bits=0, target_security_bits=120,
                    scope='terminal contract only; no extractor/NI/full-system conclusion', hashes={})
    files = [diagnostic, out/'independent', cycle_source, out/'cycles', root/'guests/fibonacci.elf']
    files += [target/('magnetar-'+s) for s in ['preprocess', 'prove', 'verify']]
    files += [target/('lib'+s+'.rlib') for s in ['mpcs', 'mfield', 'mhash']]
    files += [root/p for p in ['crates/mpcs/src/evalarg.rs', 'crates/mpcs/src/params.rs', 'crates/mhash/src/transcript.rs', 'crates/mpcs/src/ringswitch.rs', 'crates/mpcs/tests/terminal_binding_d.rs', 'scripts/check-terminal-model.py']]
    files += [p for p in out.rglob('*') if p.is_file() and p.suffix in ['.log', '.bin', '.json']]
    for p in files:
        metadata['hashes'][str(p)] = {'sha256': file_hash(p), 'bytes': p.stat().st_size}
    (out/'receipt.json').write_text(json.dumps(metadata, indent=2)+'\n')
    print(EXPECTED)
    print('SHOUT_D_TERMINAL_REVIEW_PASS source='+TARGET+' native_honest=6 native_rejected=30 model_shapes=31 selfcheck=14/14 current_binding=pass security=0 target=120')


if __name__ == '__main__':
    main()
