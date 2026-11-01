#!/usr/bin/env python3
"""Separate exact-source E20 field accounting, with a once-launch latch."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SOURCE = '2b2a908759c1c9e8cad31d8b4a48e024160504ca'
TOOLCHAIN = Path('/nix/store/sk6q51mp2b04g21rdl00vfqcfwb7apip-rust-minimal-1.99.1/bin')
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p): return json.loads(p.read_text())

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source-root', type=Path, required=True)
    ap.add_argument('--target', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--resume-finalize', action='store_true')
    a = ap.parse_args()
    source, target, out = a.source_root.resolve(), a.target.resolve(), a.out.resolve()
    timing = ROOT / 'artifacts/prover-rate/d/rc5-e20/run'
    env = dict(os.environ, PATH=str(TOOLCHAIN) + ':' + os.environ['PATH'],
               MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8', MAGNETAR_TIMING='1', MAGNETAR_RSS='1',
               MAGNETAR_FIELD_COUNTS=str(out / 'counts.jsonl'))
    for key in ['RUSTC_WRAPPER', 'BASH_ENV', 'MAGNETAR_TAPE_LEGACY']: env.pop(key, None)
    def command(argv, log, cwd=source, expected=0):
        argv = list(map(str, argv)); start = time.time()
        with (out / log).open('w') as f:
            p = subprocess.run(argv, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT)
        row = {'argv': argv, 'cwd': str(cwd), 'exit_code': p.returncode, 'expected': expected,
               'start_unix': start, 'end_unix': time.time(), 'log': log}
        with (out / 'commands.jsonl').open('a') as f: f.write(json.dumps(row) + '\n')
        assert p.returncode == expected, row
    binary = out / 'frozen-count-bin/magnetar-prove'
    if not a.resume_finalize:
        with (out / 'once-launch.json').open('x') as f:
            json.dump({'source': SOURCE, 'start_unix': time.time(), 'pid': os.getpid(),
                       'scope': 'Separate instrumented arithmetic counts only; never release timing'}, f, indent=2)
            f.flush(); os.fsync(f.fileno())
        assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == SOURCE
        identity = read(timing / 'identity.json')
        tree = subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=source, text=True).strip()
        assert identity['source'] == SOURCE and identity['crates_tree'] == tree
        binary.parent.mkdir(exist_ok=False); shutil.copy2(target / 'release/magnetar-prove', binary); binary.chmod(0o555)
        program = source / 'guests/scale/bin/fibonacci-scale.e20.elf'
        seed = out / 'input.bin'; seed.write_bytes(bytes.fromhex(read(timing / 'public.json')['input']))
        assert sha(program) == identity['elf_sha256'] and sha(seed) == identity['input_sha256']
        compiler = TOOLCHAIN / 'rustc'
        freeze = {'production_source': SOURCE, 'production_crates_tree': tree,
                  'elf_sha256': sha(program), 'input_sha256': sha(seed), 'requested_cycles': 1048576,
                  'instrumented_binary_sha256': sha(binary), 'compiler_sha256': sha(compiler),
                  'rustc_vv': subprocess.check_output([compiler, '-Vv'], text=True),
                  'overlay': read(out / 'overlay.json'), 'counter_sha256': sha(source / 'crates/mfield/src/field_counter.rs'),
                  'diagnostic_lock_sha256': sha(source / 'Cargo.lock'),
                  'source_files': {str(p.relative_to(source)): sha(p) for p in (source / 'crates').rglob('*.rs')},
                  'timing_scope': 'separate-instrumented-run', 'protocol': 'totalpcs-v5', 'tape_mode': 'contracted',
                  'build_argv': ['cargo', 'build', '--release', '--offline', '--locked', '--features', 'mprove/field-accounting'],
                  'build_log_sha256': sha(out / 'build.log'),
                  'semantics': 'Dynamic source-path calls, inclusive F256/base/backend hierarchies. Machine instruction retirement UNKNOWN. Different compiler from release; no timing attribution.'}
        (out / 'count-freeze.json').write_text(json.dumps(freeze, indent=2) + '\n')
        command([sys.executable, ROOT / 'benches/prover-profile/native-j.py', '--out', out / 'native',
                 '--identity', program, '--identity', seed, '--identity', out / 'count-freeze.json', '--',
                 binary, '--program', program, '--input', seed, '--cycles', '1048576',
                 '--proof', out / 'proof.bin', '--public', out / 'public.json'], 'controller.log')
    freeze = read(out / 'count-freeze.json')
    final = read(out / 'native/final.json'); assert final['complete'] is True and final['exit_code'] == 0
    assert sha(binary) == freeze['instrumented_binary_sha256']
    assert (out / 'proof.bin').read_bytes() == (timing / 'proof.bin').read_bytes(), 'instrumented proof differs'
    assert read(out / 'public.json') == read(timing / 'public.json')
    for name, digest in freeze['source_files'].items(): assert sha(source / name) == digest
    d = out / 'verify-inputs'; d.mkdir(exist_ok=a.resume_finalize)
    for name in ['proof.bin', 'public.json']: shutil.copy2(out / name, d / name)
    shutil.copy2(timing / 'vk.bin', d / 'vk.bin')
    verifier = timing / 'frozen-bin/magnetar-verify'
    command([verifier, '--vk', d / 'vk.bin', '--proof', d / 'proof.bin', '--public', d / 'public.json', '--cycles', '1048576'], 'honest.log', d)
    assert ' ACCEPT' in (out / 'honest.log').read_text()
    command([sys.executable, ROOT / 'benches/prover-profile/field_export.py', '--snapshots', out / 'counts.jsonl',
             '--count-freeze', out / 'count-freeze.json', '--timing-stages', timing / 'stages.json',
             '--timing-identity', timing / 'identity.json', '--out', out / 'counts-core-schema.json'], 'export.log')
    command([sys.executable, ROOT / 'benches/prover-profile/core_costs.py', timing / 'stages.json',
             '--counts', out / 'counts-core-schema.json', '--out', out / 'core-costs-with-counts.json'], 'core-costs.log')
    receipt = {'status': 'RC5_EXACT_E20_SEPARATE_FIELD_COUNTS_PASS', 'production_source': SOURCE,
               'production_crates_tree': freeze['production_crates_tree'], 'proof_sha256': sha(out / 'proof.bin'),
               'release_proof_identical': True, 'count_snapshot_sha256': sha(out / 'counts.jsonl'),
               'counts_schema_sha256': sha(out / 'counts-core-schema.json'),
               'instrumented_native': final, 'timing': 'INSTRUMENTED; not release speed',
               'paper_corresponding_operation_counts': 'UNKNOWN',
               'security': 'Full-system established0 target120; inherited required claims and c309bb08b9af OPEN'}
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(receipt['status'], flush=True)

if __name__ == '__main__': main()
