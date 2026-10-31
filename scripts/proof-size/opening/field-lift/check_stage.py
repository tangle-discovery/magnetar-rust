#!/usr/bin/env python3
"""Rerun the isolated field-lift checks; retain downstream integration failures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[4])
    ap.add_argument('--assembly', action='store_true')
    args = ap.parse_args()
    root = args.repo.resolve()
    base = root / 'scripts/proof-size/opening/field-lift'
    logs, artifacts = base / 'logs', base / 'artifacts'
    logs.mkdir(exist_ok=True, parents=True)
    artifacts.mkdir(exist_ok=True, parents=True)
    env = os.environ.copy()
    env['RUSTC_WRAPPER'] = ''
    executions = []

    def run(argv, name):
        p = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True)
        out = p.stdout + p.stderr
        f = logs / (name + '.log')
        f.write_text(out)
        executions.append({'argv': argv, 'exit': p.returncode, 'log': str(f.relative_to(root)), 'sha256': sha(f)})
        return p.returncode, out

    code, out = run(['cargo', 'test', '-p', 'mmem', '-p', 'mfield', '--release', '--offline', '--locked'], 'stage-tests')
    required = ['rng_fixture_uses_distinct_full_width_limbs', 'shared_tower_axioms_with_high_limbs',
                'roundtrip_and_tamper', 'frobenius_and_eq_cube_identity', 'f256_mle_matches_mpoly',
                'mu_irreducible_half_trace_trace_test', 'mul_square_inv_vs_naive']
    if code or any(not re.search(r'test .*' + re.escape(n) + r' \.\.\. ok', out) for n in required):
        print('MMEM_F256_STAGE_FAIL: missing or failed algebra/reduction checks')
        return 1
    counts = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;', out)
    assert sum(int(p) for p, _, _ in counts) >= 66
    code, theorem = run([sys.executable, str(base / 'artifacts/theorem_check.py')], 'theorem-recheck')
    if code or 'ONEHOT_SYMBOLIC_PASS' not in theorem or 'FULL_ERROR_UNKNOWN' not in theorem:
        print('MMEM_F256_STAGE_FAIL: independent symbolic check')
        return 1
    assembly = 'NOT_RUN'
    if args.assembly:
        build, _ = run(['cargo', 'build', '--release', '--offline', '--locked'], 'workspace-build')
        sc, _ = run(['bash', 'scripts/selfcheck.sh'], 'selfcheck')
        assembly = 'PASS' if build == 0 and sc == 0 else 'BLOCKED'
    before = json.loads((root / 'scripts/proof-size/opening/artifacts/report.json').read_text())
    raw_table = json.loads((root / 'scripts/proof-size/opening/artifacts/bytes.json').read_text())
    table = {'columns': raw_table['columns'], 'rows': []}
    for row in raw_table['rows']:
        source = 'before: bound 9a945f6 proof; after: unmeasured' if row[0] == 'total' else row[3]
        table['rows'].append([row[0], row[1], 'UNKNOWN', source, 'F256 integration not measured; no tuning promotion'])
    (artifacts / 'bytes.json').write_text(json.dumps(table, indent=2) + '\n')
    sources = sorted((root / 'crates/mmem/src').rglob('*.rs'))
    sources += [root / x for x in ['Cargo.toml', 'Cargo.lock', 'crates/mfield/src/tower256.rs',
        'crates/mfield/src/naive256.rs', 'crates/mpcs/src/params.rs', 'crates/mhash/src/transcript.rs',
        'crates/mprove/src/c3.rs', 'crates/mprove/src/pcs.rs', 'crates/mprove/src/memwire.rs',
        'crates/mprove/src/memwire_stages.rs', 'crates/mprove/src/memstages_stages.rs']]
    native = sorted((root / 'target/release/deps').glob('mmem-*'))
    native += sorted((root / 'target/release/deps').glob('mfield-*'))
    native = [p for p in native if p.is_file() and os.access(p, os.X_OK)]
    report = {
        'kind': 'evidence', 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        'source_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=root, text=True).strip(),
        'source_dirty': bool(subprocess.check_output(['git', 'diff', '--', 'crates'], cwd=root)),
        'source_sha256': {str(p.relative_to(root)): sha(p) for p in sources},
        'part_binary_sha256': {str(p.relative_to(root)): sha(p) for p in native},
        'commands': executions, 'test_counts': counts, 'assembly': assembly,
        'before': {k: before[k] for k in ['source_commit', 'source_tree', 'T', 'retired', 'proof_bytes', 'hashes']},
        'after': {'CLI_binary_sha256': 'UNKNOWN', 'proof_sha256': 'UNKNOWN', 'proof_bytes': 'UNKNOWN',
                  'T': 'UNKNOWN', 'retired': 'UNKNOWN', 'ELF_sha256': sha(root / 'guests/fibonacci.elf'),
                  'input_sha256': hashlib.sha256(bytes(range(32))).hexdigest()},
        'full_error': 'UNKNOWN', 'no_tuning_promotion': True,
        'rustc': subprocess.check_output(['rustc', '--version'], env=env, text=True).strip(),
        'hardware': subprocess.check_output(['lscpu'], text=True),
        'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
        'cost': {'wall_seconds': 'UNKNOWN', 'peak_RSS': 'UNKNOWN', 'subscription_dollars': 'UNKNOWN'},
        'limitations': ['stage tests are not full native proofs',
            'production F256 FS adapters/codecs and C3 helpers belong to other workers',
            'full reduction/PCS/Merkle/FS-QROM theorem composition remains root-owned']}
    (artifacts / 'stage-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('MMEM_F256_STAGE_PASS; FULL_ERROR_UNKNOWN; ASSEMBLY_' + assembly)
    return 2 if assembly == 'BLOCKED' else 0


if __name__ == '__main__':
    sys.exit(main())
