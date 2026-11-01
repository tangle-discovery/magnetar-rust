#!/usr/bin/env python3
"""Compute conditional local PCS losses from the compiled source's geometries.

No compiler constant, adversarial query cap, or complete certificate is inferred.
The native binary supplies parameters as DATA; exact arithmetic and controls live
here. --require-full deliberately refuses while the separate premises are open.
"""
import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
FILES = {
    'evalarg': 'crates/mpcs/src/evalarg.rs',
    'total': 'crates/mpcs/src/evalarg/total.rs',
    'transcript': 'crates/mhash/src/transcript.rs',
    'decoder': 'artifacts/noninteractive-b/extractor.rs',
    'instrument': 'crates/mpcs/examples/prefix_recovery_d.rs',
    'params': 'crates/mpcs/src/params.rs',
    'erasure': 'crates/mpcs/examples/prefix_recovery_d/erasure.rs',
    'merkle': 'crates/mpcs/examples/prefix_recovery_d/merkle_prefix.rs',
    'merkle_source': 'crates/mhash/src/merkle.rs',
}


def check(value, message):
    if not value:
        raise ValueError(message)


def parse(raw):
    schedules, groups, hashes = {}, {}, None
    for line in raw.splitlines():
        tag, *rest = line.split()
        values = dict(v.split('=', 1) for v in rest)
        if tag == 'SCHEDULE':
            n = int(values['n'])
            check(n not in schedules, 'duplicate geometry')
            schedules[n] = (int(values['queries']), int(values['rate_log']),
                            [tuple(map(int, d.split(':'))) for d in values['dims'].split(',')])
        elif tag == 'JOINT':
            n = int(values['n'])
            check(n not in groups, 'duplicate consumer group')
            groups[n] = tuple(int(values[k]) for k in ['consumers', 'terminal_n', 'joint_rounds'])
        elif tag == 'SOURCE':
            check(hashes is None, 'duplicate source map')
            hashes = values
        else:
            raise ValueError('unexpected native data')
    check(set(schedules) == set(range(6, 37)), 'missing schedule, incomplete native execution')
    check(set(groups) == set(schedules), 'missing consumer geometry')
    check(hashes is not None and set(hashes) == set(FILES), 'missing source/support binding')
    for name, file in FILES.items():
        check(hashlib.sha256((ROOT / file).read_bytes()).hexdigest() == hashes[name],
              'compiled/source drift: ' + name)
    return schedules, groups


def row_miss(n, k, s):
    check(1 <= k < n and 1 <= s <= n, 'row geometry')
    t = (n-k)//2
    agreements = n-(t+1)  # far branch, conservative also for the near branch
    if s > agreements:
        return Fraction(0)
    p = Fraction(1)
    for j in range(s):
        p *= Fraction(agreements-j, n-j)
    return p


def canonical(schedule, bits=256):
    S, e, dims = schedule
    check(bits in [128, 256], 'unknown support')
    check(S > 0 and 2 <= e <= 4 and dims and dims[0][1] >= 1, 'unsupported field/fold geometry')
    field = 0
    query = Fraction(0)
    partial = 0
    for i, (mu, nu) in enumerate(dims):
        check(mu >= 0 and nu >= 1, 'invalid dimensions')
        if i:
            check(mu+nu == dims[i-1][0], 'invalid recursive geometry')
        n, k = 1 << (mu+e), 1 << mu
        s = min(S, n)
        theta = nu-1 if i == 0 else nu
        field += theta*n + s-1 + 1  # tensor, alpha powers, lambda or beta
        query += row_miss(n, k, s)
        partial += int(s < n)
    field += 2*dims[0][0]
    return query+Fraction(field, 1 << bits), field, partial


def joint(schedule, terminal, consumers, rounds, bits=256):
    check(consumers == 3, 'consumer list differs from this native geometry axis')
    S, e, dims = schedule
    mu, nu = dims[0]
    n, k = 1 << (mu+e), 1 << mu
    s = min(S, n)
    field = consumers*((nu-1)*n + s-1 + 1) + 1 + 2*rounds
    query = consumers*row_miss(n, k, s)
    tail, tail_field, partial = canonical(terminal, bits)
    return tail+query+Fraction(field, 1 << bits), field+tail_field, partial+consumers*int(s < n)


def bits(p):
    return None if not p else math.log2(p.denominator)-math.log2(p.numerator)


def classical_prefix_bound(qpre, qafter, qverifier, qsimulation, roots, width):
    check(all(isinstance(n, int) and n >= 0 for n in [qpre, qafter, qverifier, qsimulation, roots]), 'invalid classical resources')
    check(width > 0, 'digest width')
    numerator = qpre*(qpre-1)//2 + (2*qpre+roots)*(qafter+qverifier+qsimulation)
    return min(Fraction(1), Fraction(numerator, 1 << width))


def controls(schedules, groups, raw):
    # Exact small-range calibration: one prefix-fixed target, one fresh
    # classical query. The root target is independent of the unqueried oracle.
    check(sum(v == 3 for v in range(16)) == 1, 'target-hitting calibration')
    check(classical_prefix_bound(0, 1, 0, 0, 1, 4) == Fraction(1,16), 'classical prefix known answer')
    check(classical_prefix_bound(2, 3, 0, 0, 1, 4) == 1, 'classical prefix saturation')
    rejected = 0
    for degraded in [raw.replace('SCHEDULE n=36 ', 'SCHEDULE n=35 ', 1),
                     '\n'.join(l for l in raw.splitlines() if not l.startswith('JOINT n=36 ')),
                     raw.replace('instrument=', 'unsupported=', 1)]:
        try:
            parse(degraded)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError('degraded ledger input accepted')
    # Known-answer without replacement: two agreeing points among four, three
    # distinct queries: impossible, versus with replacement probability 1/8.
    check(row_miss(4, 1, 1) == Fraction(1, 2), 'known-answer row miss')
    check(row_miss(4, 1, 3) == 0, 'distinct query exact zero')
    check(row_miss(8, 2, 2) == Fraction(3, 14), 'independent hypergeometric case')
    # A forced K-only support must not inherit the E denominator. At the
    # envelope corner its tensor term alone loses the conditional 120-bit bar.
    count, tn, rounds = groups[36]
    check(joint(schedules[36], schedules[tn], count, rounds, 128)[0] > Fraction(1, 1 << 120),
          'field-support degradation was hidden')
    rejected += 1
    try:
        joint(schedules[36], schedules[tn], 2, rounds)
    except ValueError:
        rejected += 1
    else:
        raise AssertionError('omitted consumer ledger accepted')
    return rejected


def main():
    ap = argparse.ArgumentParser(__doc__)
    ap.add_argument('--binary', default='target/release/examples/prefix_recovery_d')
    ap.add_argument('--require-full', action='store_true')
    args = ap.parse_args()
    binary = (ROOT / args.binary).resolve()
    run = subprocess.run([str(binary), '--schedule-ledger'], cwd=ROOT, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    schedules, groups = parse(run.stdout)
    rejected = controls(schedules, groups, run.stdout)
    rows = []
    for n, schedule in sorted(schedules.items()):
        count, tn, rounds = groups[n]
        p, field, partial = joint(schedule, schedules[tn], count, rounds)
        # Every threshold comparison is exact; logs are for display only.
        rows.append({'input_log_len': n, 'terminal_log_len': tn, 'consumers': count,
                     'partial_groups': partial, 'field_numerator_over_2_pow_256': field,
                     'conditional_local_bits': bits(p), 'local_bound_le_2_pow_minus_120': p <= Fraction(1, 1 << 120)})
    worst = min(rows, key=lambda r: r['conditional_local_bits'])
    # At most three dyadic source blocks, each of length <=2^mu_max,
    # fit in 2^(mu_max+2) cells. Split H therefore has log length <=mu_max+3.
    # This covers arbitrary mixed sizes/bases, not just the equal-size axis.
    max_mu = max(s[2][0][0] for s in schedules.values())
    max_terminal_n = max(6, max_mu+3)
    max_rounds = max_terminal_n-1
    check(max_terminal_n <= max(schedules), 'terminal outside native envelope')
    check(len({(s[0], s[1]) for s in schedules.values()}) == 1, 'mixed query/rate envelope needs a new calculation')
    S, e, _ = schedules[6]
    max_tail_partial = max(canonical(schedules[n])[2] for n in range(6, max_terminal_n+1))
    def top_field(s):
        S, e, dims = s
        mu, nu = dims[0]
        n = 1 << (mu+e)
        return (nu-1)*n + min(S, n)-1 + 1
    envelope_field = (3*max(map(top_field, schedules.values())) + 1 + 2*max_rounds
                      + max(canonical(schedules[n])[1] for n in range(6, max_terminal_n+1)))
    max_partial = 3+max_tail_partial
    envelope = max_partial*Fraction((1 << e)+1, 2 << e)**S+Fraction(envelope_field, 1 << 256)
    # Full-radius error/erasure recovery needs m>=k+2t. For nontrivial
    # native power-of-two message dimensions k>=2 this is all N positions.
    # This is a row-information requirement, never an adversary hash-query cap.
    max_n_schedule = schedules[36]
    Sx, ex, dx = max_n_schedule
    kx = 1 << dx[0][0]
    Nx = kx << ex
    tx = (Nx-kx)//2
    report = {'scope': 'conditional classical full-oracle local PCS arithmetic',
              'geometries': len(rows), 'negative_controls_rejected': rejected,
              'worst_three_consumer_axis': worst,
              'all_mixed_size_at_most_three_consumer_envelope': {
                  'terminal_log_len_at_most': max_terminal_n, 'partial_groups_at_most': max_partial,
                  'field_numerator_over_2_pow_256': envelope_field,
                  'query_term': str(max_partial)+'*((1+2^-'+str(e)+')/2)^'+str(S),
                  'conditional_bits': bits(envelope),
                  'bound_le_2_pow_minus_120': envelope <= Fraction(1, 1 << 120)},
              'all_local_bounds_le_2_pow_minus_120': all(r['local_bound_le_2_pow_minus_120'] for r in rows),
              'noninteractive_bound': None, 'adversary_queries': 'symbolic; no numeric cap',
              'compiler_finite_constants': None, 'full_certificate': False, 'established_bits': 0,
              'classical_prefix_opening_consistency': {
                  'bound': 'min(1, (choose(Q_pre,2) + (2*Q_pre+r)*(Q_after+Q_V+Q_sim))/2^256)',
                  'scope': 'complete classical oracle-query log, including setup; roots fixed at prefix',
                  'r': 'number of target roots; symbolic',
                  'adversarial_query_caps': None,
                  'quantum_lift': None,
                  'prefix_extractor_fresh_hash_queries': 0},
              'punctured_prefix_recovery': {
                  'unique_recovery_condition': 'm >= k+2e; equivalently 2e+u <= N-k',
                  'full_proximity_sufficient_condition': 'observed_bad_rows + u <= floor((N-k)/2)',
                  'monotone_relation': 'exists table with <=e discrepancies among defined rows',
                  'n36_top_rows': Nx, 'n36_message_rows': kx, 'n36_unique_radius': tx,
                  'defined_rows_needed_if_using_full_radius': kx+2*tx,
                  'verifier_rows_queried': min(Sx, Nx),
                  'adversary_database_defined_rows_at_commitment_prefix': None},
              'premises': ['prefix-fixed complete classical oracles and faithful authentication',
                           'full independent E folding coordinates after each applicable root',
                           'fixed pair coordinate handled by its K-linear isomorphism',
                           'complete verifier-owned consumers and actual schedules',
                           'Diamond-Gruen tensor proximity theorem within unique radius',
                           'separate round-by-round compiler and Merkle/hash emulation still required']}
    print(json.dumps(report, sort_keys=True, indent=2))
    print('PREFIX_LEDGER arithmetic_checked=true full_certificate=false established_bits=0')
    return 1 if args.require_full else 0


if __name__ == '__main__':
    raise SystemExit(main())
