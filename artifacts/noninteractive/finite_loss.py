#!/usr/bin/env python3
"""Exact rational arithmetic for the CONDITIONAL CMS19 derivation in theorem.md.

This evaluates premises; it never manufactures them. Decimal/log displays are
informational; all pass/fail and minimum-parameter decisions use Fraction.
Run from the repository root. No third-party Python dependencies.
"""
import argparse
import json
import math
from fractions import Fraction as F
from pathlib import Path

HERE = Path(__file__).resolve().parent


def bound(t, a, epsilon, digest_bits):
    # CMS19 Lemma 4.9 + Lemmas 5.9/5.10 + §8.5.1, conservatively unrolled.
    return 12 * t * t * epsilon + F(48 * t**3 + 2 * a, 2**digest_bits)


def proximity(levels, queries, log_inverse_rate):
    return levels * F(2**log_inverse_rate + 1, 2**(log_inverse_rate + 1))**queries


def ceil_log2(n):
    assert n > 0
    # n may be rational. Return the smallest integral b with 2**b >= n.
    b = n.numerator.bit_length() - n.denominator.bit_length()
    while F(2)**b < n:
        b += 1
    while F(2)**(b-1) >= n:
        b -= 1
    return b


def bits(x):
    return round(math.log2(x.denominator) - math.log2(x.numerator), 9)


def min_queries(levels, log_inverse_rate, ceiling):
    s = 0
    while proximity(levels, s, log_inverse_rate) > ceiling:
        s += 1
    return s


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--parameters', type=Path, default=HERE/'parameters.json')
    args = parser.parse_args()
    p = json.loads(args.parameters.read_text())
    active = p['active']
    levels = active['maximum_partial_levels']
    e_active = proximity(levels, active['queries'], active['log_inverse_rate'])
    scenario = p['conditional_bcs_example']
    q = int(scenario['adversary_queries'])
    a = scenario['verification_queries_and_equations_cap']
    t = q + a
    # Top-level block length of the n=36,nu=6 schedule is 2^(30+3).
    # DG24 Corollary 3.7 / Ligerito §3 charges nu*m/|F| to a tensor fold.
    # This is a necessary missing charge in a direct use of that source,
    # not a complete active RBR-knowledge derivation.
    block_length = 2**33
    tensor_coefficient = 6 * block_length
    out = {
        'scope': 'conditional fixed-statement CMS19 arithmetic; not adaptive or full proof',
        'active_proximity_bits_per_level': bits(e_active/levels),
        'active_proximity_bits_ten_level_union': bits(e_active),
        'oracle_budget': {'adversary': str(q), 'verifier_cap_scenario': a,
                         'total': str(t), 'equations_cap_scenario': a},
        'conditional_explicit_bound': '12*T^2*epsilon + (48*T^3+2*a)/2^kappa',
        'missing_tensor_charge': {
            'block_length': block_length, 'tensor_coordinates': 6,
            'coefficient': tensor_coefficient,
            'F256_interactive_error_bits': bits(F(tensor_coefficient, 2**256)),
            'quantum_bound_work_exponent_ignoring_other_terms':
                round((256 - math.log2(tensor_coefficient) - math.log2(24))/2, 9)
        },
        'query_floors': [],
        'small_coefficient_scenarios': [],
        'wider_field_scenarios': [],
        'quarter_budget_minimums': []
    }
    # Allocate one quarter to each of proximity, field, hash; leave slack.
    for log_rate in [2, 3, 4]:
        out['query_floors'].append({
            'rate': str(F(1, 2**log_rate)),
            'interactive_union_120': min_queries(levels, log_rate, F(1, 2**120)),
            'quantum_Q2pow120_proximity_at_most_quarter':
                min_queries(levels, log_rate, F(1, 48*t*t)),
            'quantum_Q2pow120_total_error2powminus120_proximity_quarter':
                min_queries(levels, log_rate, F(1, 48*t*t*2**120))
        })
    # CDHZ26 Theorems6.9/6.10 give factor80 in the RBR->PQSR stage;
    # the compiler charges 4*PQSR. This is ONLY that contribution,
    # not the full adaptive compiler bound or its Merkle terms.
    out['adaptive_successor_stage_only'] = {
        'source':'CDHZ26 / ePrint2025/2166, Theorems6.9/6.10 and11.3',
        'RBR_to_PQSR_factor':80,
        'compiler_PQSR_factor':4,
        'proximity_queries_at_rate1over8_for_320T2_term_at_most_quarter':
            min_queries(levels,3,F(1,1280*t*t)),
        'other_terms':'verifier-randomness entropy, multi-extraction, offline/online and commutativity obligations uninstantiated',
        'status':'not a complete adaptive loss certificate'
    }
    for s in [149, 298, 300, 303, 306]:
        for k in [256, 384, 512]:
            e = proximity(levels, s, 3) + F(1024, 2**256)
            b = bound(t, a, e, k)
            out['small_coefficient_scenarios'].append({
                'queries': s, 'field_bits': 256, 'coefficient': 1024,
                'digest_bits': k, 'uncapped_bound': float(b),
                'bound_at_most_half': b <= F(1, 2),
                'premise_status': 'UNPROVED small coefficient; not certificate'
            })
    for qbits, failure_bits in [(60, 120), (120, 1), (120, 120)]:
        tt = 2**qbits + a
        goal = F(1, 2**failure_bits)
        out['quarter_budget_minimums'].append({
            'adversary_log2_queries': qbits, 'target_failure_bits': failure_bits,
            'field_bits_for_small_C1024': ceil_log2(F(48*tt*tt*1024, goal)),
            'field_bits_for_source_tensor_charge':
                ceil_log2(F(48*tt*tt*tensor_coefficient, goal)),
            'digest_bits': ceil_log2(F(4*(48*tt**3+2*a), goal))
        })
    # A 384-bit digest cannot sample a uniform F512 element. The proposed
    # mixed regime embeds its 384 uniform bits injectively into F512 and
    # charges only 2**384 in every root-count/proximity bound. Extending
    # the source's bad-set cardinality argument to that subset is a premise.
    for s, kappa, entropy, other_entropy in [(300,384,384,256),
                                             (445,512,512,512)]:
        eps = (proximity(levels,s,3) + F(tensor_coefficient,2**entropy)
               + F(1024,2**other_entropy))
        b = bound(t,a,eps,kappa)
        out['wider_field_scenarios'].append({
            'queries':s, 'PCS_arithmetic_bits':512,
            'PCS_challenge_entropy_bits':entropy,
            'other_reductions_entropy_bits':other_entropy,
            'digest_bits':kappa, 'uncapped_bound':float(b),
            'bound_at_most_half':b<=F(1,2),
            'bound_at_most_2powminus120':b<=F(1,2**120),
            'status':'conditional; field/sampling/compiler/RBR migration not implemented'
        })
    # Ruler calibration: good values pass, weakened values fail, unknown
    # premises stay unproved even when the numerical scenario passes.
    assert min_queries(10, 3, F(1, 2**120)) == 149
    assert proximity(10, 148, 3) > F(1, 2**120)
    assert bound(t, a, F(1024, 2**256)+proximity(10,303,3), 384) < F(1,2)
    assert bound(t, a, F(tensor_coefficient,2**256),384) > F(1,2)
    assert not scenario['field_coefficient_small_scenario_is_proved']
    assert not all(p['premises'].values())
    out['full_system_security_bits'] = 0
    out['unestablished_premises'] = [k for k,v in p['premises'].items() if not v]
    out['verdict'] = 'GAP_REMAINS: no active noninteractive certificate'
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    main()
