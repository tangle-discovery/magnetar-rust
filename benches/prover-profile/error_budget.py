#!/usr/bin/env python3
"""Exact conditional budget sensitivity, not a Fiat-Shamir theorem.

The multipliers below are scenario axes. None is asserted to be a valid
ROM/QROM loss for this implementation. This script changes no parameters.
"""
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import subprocess


def main():
    root = Path(__file__).resolve().parents[2]
    manifest = json.loads((root / 'magnetar.json').read_text())
    queries = manifest['parameters']['queries']
    rate = Fraction(str(manifest['parameters']['rate']))
    per_query = (1 + rate) / 2
    target = Fraction(1, 2**120)
    levels = 10
    base = levels * per_query**queries
    rows = []
    for multiplier in [1, 2, 256, 1024, 2**64, 2**128]:
        count = 0
        error = Fraction(levels * multiplier)
        while error > target:
            error *= per_query
            count += 1
        rows.append({'hypothetical_multiplier': str(multiplier),
                     'minimum_queries_for_proximity_term_alone': count,
                     'current_queries_clear_target': multiplier * base <= target})
    output = {
        'classification': 'exact conditional arithmetic; theorem and premises remain open',
        'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        'manifest_sha256': hashlib.sha256((root / 'magnetar.json').read_bytes()).hexdigest(),
        'queries': queries, 'rate': str(rate), 'partial_levels_scenario': levels,
        'target': str(target), 'proximity_union': str(base),
        'proximity_only_bits': -math.log2(base),
        'remaining_additive_budget': str(target - base),
        'max_multiplier_if_no_other_error': str(target / base),
        'max_multiplier_float': float(target / base),
        'scenarios': rows,
        'security_bits_declared': manifest['security_bits'],
        'whole_system_bound_established': False,
        'limits': ['No chosen multiplier is justified by this script.',
                   'Query-only bounds do not repair missing consumers, transcript binding or field-regime mismatches.',
                   'Higher query counts in this table are arithmetic scenarios, not recommended or implemented parameters.',
                   'The full theorem must charge all reductions, commitments, decoding, hashing and Fiat-Shamir under a stated adversary regime.'],
    }
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
