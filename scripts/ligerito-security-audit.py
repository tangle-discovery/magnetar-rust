#!/usr/bin/env python3
"""Exact query/distribution arithmetic and mixed-field source observations.

This deliberately emits UNKNOWN for composed security. The theorem scenarios
are arithmetic illustrations, not a claim that a Fiat-Shamir theorem applies.
"""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
from itertools import permutations
import json
import math
from pathlib import Path
import re
import subprocess


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    repo = args.repo.resolve()
    source_files = ['crates/mpcs/src/evalarg.rs', 'crates/mpcs/src/params.rs',
                    'crates/mhash/src/transcript.rs', 'crates/mprove/src/memwire.rs',
                    'crates/mprove/src/memwire_stages.rs', 'crates/mprove/src/memstages_stages.rs',
                    'crates/mmem/src/dep/field.rs', 'crates/mmem/src/dep/transcript.rs']
    sources = {p: (repo / p).read_text() for p in source_files}
    assert 'pub const QUERIES: usize = 149;' in sources[source_files[1]]
    assert 'pub const LOG_INV_RATE: u32 = 3;' in sources[source_files[1]]
    assert 'pub const MAX_LOG_LEN: u32 = 36;' in sources[source_files[1]]
    assert 'tr.challenge_u64(dom::PCS, bound)' in sources[source_files[0]]
    assert 'n as u32' not in sources[source_files[0]].split('fn sample_queries(')[1].split('\n}')[0]
    observations = []
    for name in ['crates/mprove/src/memwire.rs', 'crates/mprove/src/memstages_stages.rs']:
        src = sources[name]
        assert re.search(r'\btype K\s*=\s*u128;', src)
        assert 'tr.challenge_field(d).0' in src
        assert 'F256::from_k(FK(x))' in src
        observations.append(dict(path=name, challenge_support_bits=128,
                                 ledger_embedding_adds_entropy=False))
    assert 'pub type K = u128;' in sources['crates/mmem/src/dep/field.rs']
    assert 'fn challenge_field(&mut self) -> u128;' in sources['crates/mmem/src/dep/transcript.rs']

    # Exhaust every residue for a reduced-width version of the exact prefix
    # rule; calibration exposes modulo bias when there is no rejection.
    cells = 0
    for bits in range(1, 9):
        total = 1 << bits
        for n in range(1, total):
            limit = (total // n) * n
            counts = Counter(v % n for v in range(total) if v < limit)
            assert set(counts) == set(range(n))
            assert set(counts.values()) == {total // n}
            if total % n:
                biased = Counter(v % n for v in range(total))
                assert len(set(biased.values())) == 2
            cells += 1
    # Conditional on rejecting repeated indices, all distinct ordered draws
    # have equal probability; sorting has exactly s! preimages per subset.
    subset_cells = 0
    for n in range(1, 9):
        for s in range(1, min(n, 4) + 1):
            counts = Counter(tuple(sorted(q)) for q in permutations(range(n), s))
            assert len(counts) == math.comb(n, s)
            assert set(counts.values()) == {math.factorial(s)}
            subset_cells += 1
    exact64 = []
    for n in [1 << 32, (1 << 32) + 1, 1 << 33, (1 << 63) + 1, (1 << 64) - 1]:
        copies = (1 << 64) // n
        limit = copies * n
        assert limit <= 1 << 64 and limit % n == 0
        assert (1 << 64) - limit < n
        exact64.append(dict(n=n, acceptance_limit=limit, preimages_per_residue=copies))

    q = Fraction(9, 16) ** 149
    query_union = 10 * q
    target = Fraction(1, 1 << 120)
    assert query_union < target
    assert 10 * Fraction(9, 16) ** 148 > target
    units = query_union * (1 << 128)
    slack = 256 - units
    # This reprices ONE HISTORICAL ledger row, not an audited current-stage
    # degree count or a demonstrated attack on the implementation.
    historical_register_units = 6 * (6 + 20) * 4
    assert historical_register_units > slack
    bits = lambda p: -math.log2(float(p))
    result = dict(
        source=subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip(),
        source_sha256={p: hashlib.sha256((repo / p).read_bytes()).hexdigest() for p in source_files},
        S=149, rate='1/8', max_log_len=36,
        distribution=dict(exhaustive_reduced_width_cells=cells, subset_cells=subset_cells,
                          modulo_without_rejection_canary='REJECTED', exact64=exact64),
        query_only=dict(per_level_bits=bits(q), ten_level_bits=bits(query_union),
                        three_level_bits=bits(3 * q), exact_error=str(query_union),
                        error_units_2neg128=str(units), slack_units_2neg128=str(slack),
                        maximum_multiplicative_loss=float(target / query_union),
                        S148_canary='REJECTED'),
        memory_observations=observations,
        historical_row_scenario=dict(coefficient=historical_register_units, field_bits=128,
            row_bits=128 - math.log2(historical_register_units),
            query_plus_row_bits=bits(query_union + Fraction(historical_register_units, 1 << 128)),
            status='REPRICING SCENARIO ONLY: exact current degree union still required'),
        dfm_scenarios=dict(
            scope='Theorem 3/Corollary 13 arithmetic only; implementation applicability UNKNOWN',
            one_challenge_q1_loss=9, one_challenge_q1_query_bits=bits(9 * query_union),
            multiround=[dict(n=n, q=queries, loss=str(Fraction((2 * queries + n + 1) ** (2 * n), math.factorial(n))))
                        for n, queries in [(1, 1), (2, 1), (2, 1 << 20)]],
            additive_term='Corollary 13: sum_x epsilon_x = n!/|C| BEFORE rearranging the inequality'),
        fullsecurity='UNKNOWN',
        reason='Actual memory degrees, transcript-to-theorem mapping, adversary budgets and adaptive Merkle reduction unbound.')
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + '\n')
    print('QUERY_DISTRIBUTION_OK MODULO_CANARY_REJECTED S148_CANARY_REJECTED fullsecurity=UNKNOWN')


if __name__ == '__main__':
    main()
