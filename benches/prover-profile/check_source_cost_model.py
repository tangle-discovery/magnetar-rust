#!/usr/bin/env python3
"""Calibrate the accounting instrument against changed representation sources."""
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[2]
    script = root / 'benches/prover-profile/source_cost_model.py'
    argv = ['python3', str(script), '--repo', str(root)]
    good = subprocess.run(argv, text=True, capture_output=True)
    if good.returncode != 0:
        raise SystemExit(good.stderr)
    doc = json.loads(good.stdout)
    checks = [{'control': 'honest_source', 'exit': good.returncode, 'expected': 0,
               'source_commit': doc['source_commit']}]
    files = list(doc['source_sha256'])
    variants = [
        ('missing_dense_field', 'let mut f_rj = vec![K::ZERO; t * 8];', 'let mut f_rj = vec![K::ZERO; t];'),
        ('packed_storage_changed', 'words: vec![0u128; bits.div_ceil(128)]', 'words: vec![0u128; bits]'),
    ]
    for label, old, new in variants:
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp)
            for name in files:
                dest = other / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text((root / name).read_text().replace(old, new))
            result = subprocess.run(['python3', str(script), '--repo', str(other)],
                                    capture_output=True, text=True)
            checks.append({'control': label, 'exit': result.returncode,
                           'expected': 'nonzero', 'stderr': result.stderr.strip()})
            if result.returncode == 0:
                raise SystemExit('accounting instrument accepted changed representation: ' + label)
    print(json.dumps({'classification': 'accounting ruler calibration; not cryptographic evidence',
                      'checks': checks, 'verdict': 'ACCOUNTING_RULER_CALIBRATION_PASS'}, indent=2))


if __name__ == '__main__':
    main()
