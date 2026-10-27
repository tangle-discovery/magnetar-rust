#!/usr/bin/env python3
"""Recompute the manifest/engine RS-query budget with exact rational arithmetic.

This checks the unique-decoding query union only. It does not certify the
interactive argument, Merkle binding, or the Fiat-Shamir/QROM reduction.
"""
import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import re
import sys


def main():
    root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--manifest', type=Path, default=root / 'magnetar.json')
    ap.add_argument('--params', type=Path, default=root / 'crates/mpcs/src/params.rs')
    args = ap.parse_args()
    manifest = json.loads(args.manifest.read_text())
    source = args.params.read_text()

    def constant(name):
        found = re.search(r'pub const ' + name + r'\s*:\s*\w+\s*=\s*(\d+)\s*;', source)
        if found is None:
            raise ValueError(f'missing engine constant {name}')
        return int(found.group(1))

    queries = constant('QUERIES')
    rate = Fraction(1, 1 << constant('LOG_INV_RATE'))
    levels = constant('MAX_PARTIAL_LEVELS')
    params = manifest['parameters']
    if type(params['queries']) is not int or params['queries'] != queries:
        raise ValueError('manifest queries differ from engine')
    if Fraction(str(params['rate'])) != rate:
        raise ValueError('manifest rate differs from engine')
    if queries <= 0 or not 0 < rate < 1 or levels <= 0:
        raise ValueError('invalid query/rate/level regime')
    per_query = (1 + rate) / 2
    per_level = per_query ** queries
    union = levels * per_level
    target_bits = 120
    target = Fraction(1, 1 << target_bits)
    declared = manifest['security_bits']
    if type(declared) not in (int, float) or not math.isfinite(declared):
        raise ValueError('non-finite or invalid declared security')
    if declared > -math.log2(per_level):
        raise ValueError('declared security exceeds query bound')
    if union > target:
        raise ValueError('engine envelope query union exceeds 2^-120')
    report = {
        'scope': 'RS unique-decoding query union only; not full proof soundness',
        'queries': queries,
        'rate': str(rate),
        'max_partial_levels': levels,
        'per_level_bits': -math.log2(per_level),
        'query_union_bits': -math.log2(union),
        'three_level_bits': -math.log2(3 * per_level),
        'union_numerator': str(union.numerator),
        'union_denominator': str(union.denominator),
        'manifest_sha256': hashlib.sha256(args.manifest.read_bytes()).hexdigest(),
        'params_sha256': hashlib.sha256(args.params.read_bytes()).hexdigest(),
        'remaining_security_review': ['argument reduction', 'Merkle binding model', 'Fiat-Shamir/QROM loss'],
    }
    print(json.dumps(report, indent=2, allow_nan=False))
    print('PARAMETER_AUDIT_OK')


if __name__ == '__main__':
    try:
        main()
    except (KeyError, ValueError, OSError, TypeError) as exc:
        print(f'PARAMETER_AUDIT_FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
