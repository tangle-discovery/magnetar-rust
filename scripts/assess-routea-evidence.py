#!/usr/bin/env python3
"""Assess raw native receipts; incomplete/NaN/self-declared growth cannot pass."""
import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import statistics
import struct
import tempfile


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load(p):
    return json.loads(p.read_text())


def commands(root, receipt):
    result = {}
    for row in receipt['commands']:
        if row['status'] != 'FINISHED':
            continue
        assert isinstance(row['exit'], int) and row['exit'] >= 0, row['label']
        for key in ['wall_s', 'cpu_s', 'peak_rss_bytes']:
            value = row[key]
            assert type(value) in (int, float) and math.isfinite(value) and value >= 0, (row['label'], key)
        assert row['wall_s'] > 0 and row['peak_rss_bytes'] > 0
        log = root / row['log']
        assert sha(log) == row['log_sha256'], log
        result[row['label']] = row
    return result


def assess(root):
    checks = load(root / 'checks/checks.json')
    assert checks['status'] == 'FINISHED'
    rows = commands(root / 'checks', checks)
    for label in ['build', 'selfcheck', 'current-binding', 'cross-preprocess']:
        assert rows[label]['exit'] == 0
    for label in ['wrong-output', 'cross-program']:
        assert rows[label]['exit'] == 1
        assert 'REJECT' in (root / 'checks' / rows[label]['log']).read_text()
    assert 'PASS=14 FAIL=0 SKIP=0' in (root / 'checks/selfcheck.log').read_text()
    binding = root / 'checks/binding'
    assert 'ACCEPT' in (binding / 'command-3.log').read_text()
    assert 'vs verify: RoundSumMismatch' in (binding / 'command-5.log').read_text()
    assert 'CURRENT_UNSAT_RELATION_REJECTED=true' in (binding / 'command-4.log').read_text()
    assert 'CURRENT_BINDING_REGRESSION_PASS' in (binding / 'command-4.log').read_text()
    assert 'NATIVE_CURRENT_BINDING_PASS' in (root / 'checks/current-binding.log').read_text()
    pub = load(binding / 'public.json')
    wrong = load(binding / 'wrong-output.json')
    assert pub['program'] == wrong['program'] and pub['input'] == wrong['input']
    assert pub['output'] != wrong['output']
    assert (binding / 'vk.bin').read_bytes() != (binding / 'wrong-vk.bin').read_bytes()
    assert (binding / 'proof.bin').read_bytes() != (binding / 'modified.bin').read_bytes()
    native = load(binding / 'receipt.json')
    for name, digest in native['hashes'].items():
        p = binding / name
        if p.exists():
            assert sha(p) == digest, p
    pair = load(root / 'pair/pair.json')
    assert pair['source_commit'] == checks['source_commit']
    for name, digest in checks['hashes'].items():
        if name.startswith(('crates/', 'vendor/', 'target/')):
            assert pair['hashes'][name] == digest, name
    pair_rows = commands(root / 'pair', pair)
    rungs = {}
    for rung in pair['rungs']:
        k = rung['k']
        d = root / 'pair' / f'e{k}'
        raw = (d / 'proof.bin').read_bytes()
        magic, version, log_t, retired = struct.unpack('<4sIII', raw[:16])
        assert magic == b'MAGP' and version == 1 and log_t == k
        assert (1 << (k - 1)) < retired <= 1 << k
        assert retired == rung['retired'] and len(raw) == rung['proof_bytes']
        for name in ['proof', 'public', 'vk']:
            suffix = '.json' if name == 'public' else '.bin'
            assert sha(d / (name + suffix)) == rung[name + '_sha256']
        assert pair_rows[f'e{k}-prove']['exit'] == 0
        assert load(d / 'public.json')['input'] == pair['input_hex']
        rungs[k] = rung
    trace_path = root / 'trace/trace.json'
    if trace_path.exists():
        trace = load(trace_path)
        trace_rows = commands(root / 'trace', trace)
        for obs in trace['observations']:
            k = obs['log2_t']
            assert trace_rows[f'e{k}-rvrun']['exit'] == 0
            assert obs['observed_output'] == obs['expected_output']
            if k in rungs:
                assert obs['retired'] == rungs[k]['retired']
                assert load(root / 'pair' / f'e{k}' / 'public.json')['output'] == obs['expected_output']
    paired_controls = []
    for k in rungs:
        controls_path = root / f'e{k}-controls/controls.json'
        if not controls_path.exists():
            continue
        controls = load(controls_path)
        controls_root = controls_path.parent
        assert controls['status'] == 'FINISHED'
        control_rows = commands(controls_root, controls)
        for label in ['honest', 'modified-proof', 'wrong-output', 'cross-program']:
            row = control_rows[f'e{k}-{label}']
            assert row['exit'] == (0 if label == 'honest' else 1)
            assert ('ACCEPT' if label == 'honest' else 'REJECT') in (controls_root / row['log']).read_text()
            assert row['argv'][row['argv'].index('--cycles') + 1] == str(1 << k)
        expected = {name + ('.json' if name == 'public' else '.bin'): rungs[k][name + '_sha256'] for name in ['vk', 'public', 'proof']}
        for name, digest in controls['inputs'].items():
            if Path(name).parent.name == f'e{k}':
                assert digest == expected[Path(name).name]
        paired_controls.append(k)
    result = {'kind': 'evidence', 'native_controls': 'PASS', 'source_commit': pair['source_commit'],
              'source_tree': pair['source_tree'], 'rungs': list(rungs.values()),
              'scope': 'Assessment of executed unsafe-baseline diagnostics; full-system soundness and strict cycle-budget claims remain open.',
              'wall_growth': None, 'compute_growth': None, 'paired_controls': paired_controls}
    if 20 not in rungs or pair['status'] != 'FINISHED':
        assert 'wall_growth' not in pair and 'wall_growth_le_8' not in pair
        result.update(status='PARTIAL', validity='LARGER_PROOF_OR_COMPARISON_PENDING',
                      literal='True-trace 256x growth: UNKNOWN pending honest larger proof.')
        return result
    assert set(rungs) == {12, 20}
    medians = {}
    for k in (12, 20):
        measured = []
        for i in range(8):
            row = pair_rows[f'e{k}-verify-{i}']
            assert row['exit'] == 0
            assert 'ACCEPT' in (root / 'pair' / row['log']).read_text()
            if i:
                measured.append(row)
        medians[k] = {key: statistics.median(r[key] for r in measured) for key in ['wall_s', 'cpu_s', 'peak_rss_bytes']}
    ratio = medians[20]['wall_s'] / medians[12]['wall_s']
    assert abs(pair['wall_growth'] - ratio) < 1e-12
    assert pair['wall_growth_le_8'] == (ratio <= 8)
    result.update(status='PASS' if ratio <= 8 else 'FAIL', validity='MEASURED_PAIR',
                  medians=medians, wall_growth=ratio, wall_growth_le_8=ratio <= 8)
    warm_path = root / 'warm/warm.json'
    if warm_path.exists():
        warm = load(warm_path)
        assert warm['status'] == 'FINISHED'
        commands(root / 'warm', warm)
        values = {12: [], 20: []}
        for k in (12, 20):
            for i in range(3):
                runs = re.findall(r'\[verify-warm\] run (\d+)/8 ([0-9.]+) ms ACCEPT', (root / 'warm' / f'e{k}-warm-{i}.log').read_text())
                assert len(runs) == 8 and [int(n) for n, _ in runs] == list(range(1, 9))
                values[k].extend(float(ms) for n, ms in runs if int(n) > 1)
        median = {k: statistics.median(v) for k, v in values.items()}
        compute_ratio = median[20] / median[12]
        assert abs(warm['compute_growth'] - compute_ratio) < 1e-12
        result.update(compute_growth=compute_ratio, median_compute_ms=median,
                      compute_growth_le_8=compute_ratio <= 8)
    return result


def selftest(root):
    assess(root)
    with tempfile.TemporaryDirectory(prefix='routea-ruler-', dir=root.parent) as tmp:
        d = Path(tmp) / 'copy'
        shutil.copytree(root, d, ignore=shutil.ignore_patterns('exports'))
        original = load(d / 'pair/pair.json')
        bad = copy.deepcopy(original)
        if bad['status'] == 'FINISHED':
            bad['commands'][0]['wall_s'] = float('nan')
        else:
            bad['wall_growth'] = 1.0
        (d / 'pair/pair.json').write_text(json.dumps(bad))
        try:
            assess(d)
        except (AssertionError, KeyError, FileNotFoundError):
            pass
        else:
            raise AssertionError('degraded/NaN growth certificate was accepted')
        (d / 'pair/pair.json').write_text(json.dumps(original))
        (d / 'checks/selfcheck.log').write_text('NATIVE_CONTROLS_PASS\n')
        try:
            assess(d)
        except AssertionError:
            pass
        else:
            raise AssertionError('delivered verdict substituted for native logs was accepted')
    print('EVIDENCE_RULER_CANARIES_REJECTED=2')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifacts', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--selftest', action='store_true')
    args = p.parse_args()
    result = assess(args.artifacts)
    if args.selftest:
        selftest(args.artifacts)
    args.out.write_text(json.dumps(result, indent=2) + '\n')
    print('ROUTEA_EVIDENCE_ASSESSED_' + result['status'])


if __name__ == '__main__':
    main()
