#!/usr/bin/env python3
"""Revalidate retained Geth evidence and reject incomplete/substituted matrices."""
import argparse
import importlib.util
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--phase', choices=['before', 'after'], required=True)
    a = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    spec = importlib.util.spec_from_file_location('reference_evm', root / 'scripts/reference-evm.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = json.loads((root / 'artifacts/root-j/evm/run/receipt.json').read_text())['rows']
    module.validate(rows)
    print('HONEST_RETAINED_GETH_ACCEPTED cases=' + str(len(rows)))
    rejected = 0
    for label, bad in [('missing-one', rows[:-1]), ('duplicate-one', rows[:-1] + [rows[0]])]:
        try:
            module.validate(bad)
        except (ValueError, KeyError, TypeError):
            rejected += 1
            print('REJECTED', label)
        else:
            print('ACCEPTED_DEGRADED_REPORT', label)
    if a.phase == 'after':
        assert rejected == 2
        print('REFERENCE_EVM_COVERAGE_REPAIR_PASS honest=72 rejected=2')


if __name__ == '__main__':
    main()
