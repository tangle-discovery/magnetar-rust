#!/usr/bin/env python3
"""Exhaustive leaf boundary controls after a changed bench interface; no large proof."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[4]
ROOT = '7f403ca540e152127e816026129b9dec921f5fc9'
BASELINE = '61bb34e166db5547b8b552f0b1f8ac85460f258a'
SOURCE = BASE / '.production'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    receipt = json.loads((BASE / 'receipt.json').read_text())
    assert receipt['production_source'] == BASELINE
    tree_argv = ['git', '-C', str(REPO), 'ls-tree', '-r', '--format=%(objectname) %(path)', BASELINE, '--', 'Cargo.toml', 'Cargo.lock', '.cargo', 'vendor', 'crates', 'guests/tools', 'guests/bin']
    entries = subprocess.check_output(tree_argv, text=True).splitlines()
    for entry in entries:
        blob, path = entry.split(' ', 1)
        data = (SOURCE / path).read_bytes()
        assert hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == blob
    unchanged = []
    for path in ['crates/mprove/src/c3.rs', 'crates/mprove/src/pcs.rs', 'crates/mprove/src/memstages.rs', 'crates/marith/src/s1.rs']:
        latest = subprocess.check_output(['git', '-C', str(REPO), 'show', ROOT + ':' + path])
        assert latest == (SOURCE / path).read_bytes()
        unchanged.append({'path': path, 'sha256': hashlib.sha256(latest).hexdigest()})
    absent = []
    for path in ['crates/marith/src/ecout_constraints.rs', 'crates/mprove/src/ecout_third_read.rs']:
        argv = ['git', '-C', str(REPO), 'cat-file', '-e', ROOT + ':' + path]
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert p.returncode != 0
        absent.append({'argv': argv, 'exit': p.returncode, 'error': p.stdout.decode()})
    compile_argv = json.loads((BASE / 'compile-argv.json').read_text())
    compile_argv[compile_argv.index('-o') + 1] = str(BASE / 'deep.bin')
    for i, arg in enumerate(compile_argv):
        if arg == '--extern':
            name, path = compile_argv[i + 1].split('=', 1)
            assert sha(path) == receipt['libraries'][name]['sha256']
    env = dict(os.environ, RUSTC_WRAPPER='', MAGNETAR_THREADS='2', PATH='/opt/cache/cargo/bin:' + os.environ['PATH'])
    p = subprocess.run(compile_argv, cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (BASE / 'deep-build.log').write_bytes(p.stdout)
    assert p.returncode == 0, p.stdout[-1000:]
    argv = [str(BASE / 'deep.bin'), '--ecout-repair-exhaustive', str(BASE / 'small.elf')]
    started = time.monotonic()
    p = subprocess.run(argv, cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    elapsed = time.monotonic() - started
    (BASE / 'deep-native.log').write_bytes(p.stdout)
    text = p.stdout.decode()
    assert p.returncode == 0, text[-1500:]
    expected = 'ECOUT_ALL_LEAVES_PASS missing=67 different_point=67 forged_value=67 offwrite_cpu_substitution=1 accepted_false_proofs=0'
    assert expected in text
    assert 'retired=35 virtual_rows=64 output_bytes=10' in text
    result = {
        'nativeSandboxID': receipt['nativeSandboxID'], 'compiled_dependencies_source': BASELINE,
        'checked_source_blobs': len(entries), 'latest_inspected_root': ROOT,
        'root_unchanged_interfaces': unchanged, 'root_missing_modules': absent,
        'root_C3_activation': 'OPEN; no production repair section/leaf adapter exists in inspected root',
        'compile_argv': compile_argv, 'compile_exit': 0, 'argv': argv, 'exit': 0,
        'elapsed_wall_s_diagnostic_only': elapsed, 'proof_stage_scope': receipt['scope'],
        'elf_sha256': sha(BASE / 'small.elf'), 'input_hex': receipt['input_hex'],
        'retired_instructions': 35, 'virtual_rows': 64, 'output_bytes': 10,
        'leaf_omissions_rejected': 67, 'different_points_rejected': 67, 'forged_values_rejected': 67,
        'offwrite_cpu_substitution_rejected': 1, 'accepted_false_proofs': 0,
        'existing_rejections': 14, 'new_rejections': 202,
        'source_sha256': {'benches/tape-publicio-endpoints.rs': sha(REPO / 'benches/tape-publicio-endpoints.rs'), 'run_deep.py': sha(BASE / 'run_deep.py')},
        'binary_sha256': sha(BASE / 'deep.bin'), 'native_log_sha256': sha(BASE / 'deep-native.log'),
        'rustc': receipt['rustc'], 'hardware': receipt['hardware'], 'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'full_system_established_bits': 0, 'target_bits': 120, 'NI': 'UNKNOWN', 'c309bb08b9af': 'OPEN',
        'next_eligible_route': 'root canonical s1/C3 integration and explicit physical-index common PCS; then small full-production gate'
    }
    (BASE / 'deep-receipt.json').write_text(json.dumps(result, indent=2) + '\n')
    print(expected)
    print('ECOUT DEEP PASS new_rejections=202 existing=14; C3 activation OPEN; security0/120')


if __name__ == '__main__':
    main()
