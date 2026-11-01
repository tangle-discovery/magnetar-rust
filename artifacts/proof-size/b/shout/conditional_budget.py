#!/usr/bin/env python3
"""Source-pinned conditional interactive arithmetic; never a NI certificate."""
import argparse
from fractions import Fraction as F
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent


def check_sources(bindings):
    for name, digest in bindings.items():
        path = Path(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('unsafe source path')
        if hashlib.sha256((ROOT / path).read_bytes()).hexdigest() != digest:
            raise ValueError('source changed: re-audit ' + name)


def shout(lt, a, lw):
    if any(type(x) is not int for x in (lt, a, lw)):
        raise ValueError('integer geometry required')
    if not (0 <= lt <= 30 and 1 <= a <= 30 and 0 <= lw <= 12 and a <= 2 ** lw):
        raise ValueError('unsupported Shout geometry')
    q = 1 << 256
    return {
        'collision_address': F(3 * a, q - 2),
        'collision_cycle_isolation': F(lt, q),
        'collision_sumcheck': F(4 * lt, q),
        'lookup_linear_batch': F(1, q),
        'lookup_cycle_isolation': F(lt, q),
        'lookup_sumcheck': F(2 * (lt + a + lw), q),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path)
    parser.add_argument('--require-complete', action='store_true')
    args = parser.parse_args()
    bindings = json.loads((HERE / 'source-bindings.json').read_text())
    check_sources(bindings)
    spec = importlib.util.spec_from_file_location('canonical_ledger', ROOT / 'scripts/security-ledger-a.py')
    ledger = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)
    # Both the binding checker and geometry reject degraded inputs.
    negative = 0
    broken = dict(bindings)
    broken[next(iter(broken))] = '0' * 64
    try:
        check_sources(broken)
    except ValueError:
        negative += 1
    for dims in [(-1, 1, 1), (1, 0, 1), (1, 3, 1), (True, 1, 1)]:
        try:
            shout(*dims)
        except ValueError:
            negative += 1
    assert negative == 5
    cases = []
    tape_src = (ROOT / 'crates/mprove/src/memstages.rs').read_text()
    for lt, a, lw, lq in [(12, 6, 8, 3), (20, 6, 8, 3), (20, 6, 8, 20), (24, 30, 12, 20)]:
        terms = shout(lt, a, lw)
        total = sum(terms.values(), F(0))
        assert total == F(3 * a, (1 << 256) - 2) + F(8 * lt + 2 * a + 2 * lw + 1, 1 << 256)
        tape = ledger.tape_weighting(tape_src, lt, lq, 7)
        pcs = ledger.proximity(149, 3, 10)
        tape_error = F(int(tape['conditional_weighting_error']['numerator']),
                       int(tape['conditional_weighting_error']['denominator']))
        cases.append({'lt': lt, 'a': a, 'lw': lw, 'output_log': lq,
                      'shout_terms': {k: ledger.exact(v) for k, v in terms.items()},
                      'shout_conditional_union': ledger.exact(total),
                      'canonical_tape_weighting_only': tape,
                      'pcs_proximity_only': ledger.exact(pcs),
                      'known_subtotal_only': ledger.exact(total + tape_error + pcs)})
    report = {'conditional_interactive_budget': 'PARTIAL', 'whole_NI_theorem': 'ROOT',
              'target_bits': 120, 'established_bits': 0, 'source_bindings': bindings,
              'negative_controls_rejected': negative, 'cases': cases,
              'premises': ['fixed Boolean OHF, PC, Fetch and VK ROM before all challenges',
                           'uniform independent interactive F256 challenges; collision coordinate support q-2',
                           'source cubic nonzero-row lemma, exact public-factor degree schedule',
                           'all terminal claims discharged to identical tables and full F256 points'],
              'excluded': ['other reduction errors', 'tape sumcheck errors',
                           'PCS batching/ring switching/evaluation algebraic errors',
                           'hash binding/extraction losses', 'virtual consumer construction',
                           'literal single joint PCS', 'Fiat-Shamir theorem and losses']}
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + '\n')
    for row in cases:
        print('SHOUT_CONDITIONAL', row['lt'], row['a'], row['lw'],
              'bits=' + str(row['shout_conditional_union']['bits']),
              'tape_weight_bits=' + str(row['canonical_tape_weighting_only']['conditional_weighting_error']['bits']))
    print('CONDITIONAL_BUDGET_PARTIAL negative_controls=5 established0 whole_NI_theorem=ROOT')
    return 1 if args.require_complete else 0


if __name__ == '__main__':
    raise SystemExit(main())
