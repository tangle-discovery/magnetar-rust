#!/usr/bin/env python3
"""Exact conditional event accounting from the measured native geometry.

The accompanying symbolic derivation applies to every supported dimension and
every field element. This is arithmetic/source binding, not a soundness oracle.
No finite field probes are promoted to a cryptographic security certificate.
"""
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re


def main():
    root = Path(__file__).resolve().parents[3]
    dest = root / 'artifacts/proof-size/shout-a'
    receipt = json.loads((dest / 'after/receipt.json').read_text())
    text = (dest / 'after-pcs-anatomy-v2.log').read_text()
    line = next(l for l in text.splitlines() if l.startswith('NATIVE_PCS_COUNTS'))
    fields = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', line)}
    n, a, lw = receipt['log_t'], fields['a_ROM'], fields['width_vars']
    q = 1 << 256
    # Witness/table are fixed before r, alpha, gamma and cycle weight draws.
    # r coordinates reject the two roots of X^2+X+1 in the full F256 field.
    collision = {'address_test': Fraction(3 * a, q - 2),
                 'cycle_weight': Fraction(n, q), 'sumcheck': Fraction(4 * n, q)}
    lookup = {'linear_batch': Fraction(1, q), 'cycle_weight': Fraction(n, q),
              'sumcheck': Fraction(2 * (n + a + lw), q)}
    epsilon_shout = sum(collision.values()) + sum(lookup.values())
    assert epsilon_shout == Fraction(3 * a, q - 2) + Fraction(8 * n + 2 * a + 2 * lw + 1, q)
    sc = receipt['shout_sumchecks']
    assert [s['degree_sum'] for s in sc] == [4 * n, 2 * (n + a + lw)]
    # Each existing independent table opening has one linear batching event,
    # degree2 Mosaic SC and one transpose batch followed by degree2 RS SC.
    def bit_open(l):
        assert l >= 9
        return {'mosaic_batch': Fraction(1, q), 'mosaic_sumcheck': Fraction(2 * l, q),
                'transpose_batch': Fraction(1, q), 'ringswitch_sumcheck': Fraction(2 * (l - 8), q)}
    openings = {name: bit_open(fields['l_' + name]) for name in ['G', 'ROM', 'RAM0']}
    opening_errors = {name: sum(terms.values()) for name, terms in openings.items()}
    assert all(opening_errors[k] == Fraction(4 * fields['l_' + k] - 14, q) for k in openings)
    source_paths = ['crates/mprove/src/shout_stage.rs', 'crates/mprove/src/pcs.rs',
                    'crates/mpcs/src/mosaic.rs', 'crates/mpcs/src/ringswitch.rs',
                    'crates/mhash/src/transcript.rs', 'crates/mfield/src/tower256.rs']
    sources = {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in source_paths}
    source = (root / source_paths[0]).read_text()
    assert 'ts.challenge_field(' not in source
    assert 'put_fields256(&mut frame, &p.finals)' in source
    assert source.count('shout_bind_terminal(&') == 2
    assert 'shout_bind_terminal(p, ts);' in source
    manifest = json.loads((root / 'magnetar.json').read_text())
    assert manifest['security_bits'] == 0
    assert manifest['parameters'] == {'queries': 149, 'rate': 0.125}
    def encode(o):
        if isinstance(o, Fraction):
            return {'numerator': str(o.numerator), 'denominator': str(o.denominator)}
        if isinstance(o, dict):
            return {k: encode(v) for k, v in o.items()}
        return o
    result = {'geometry': {'n': n, 'a': a, 'lw': lw, **fields}, 'source_sha256': sources,
              'collision': collision, 'lookup': lookup, 'Shout_total': epsilon_shout,
              'independent_opening_events': openings,
              'Shout_plus_G_ROM_statistical': epsilon_shout + opening_errors['G'] + opening_errors['ROM'],
              'Shout_plus_G_ROM_RAM0_statistical': epsilon_shout + sum(opening_errors.values()),
              'virtual_path_symbolic': {
                  'one_address_exact_one': '3*a/(q-2) + (a+8*n)/q',
                  'one_Pc_pullback': '2*(n+a)/q',
                  'one_Fetch_pullback': '2*(n+a+lw)/q',
                  'integrated_request_counts': 'UNKNOWN; root owns the complete proof queue',
                  'joint_PCS_extension_error': 'UNKNOWN; independent root certificate required'},
              'excluded': ['Ligerito proximity/evaluation knowledge errors', 'commitment/hash extraction/binding',
                           'other reductions and virtual-consumer/request linkage', 'Fiat-Shamir ROM/QROM losses'],
              'established_bits': 0, 'true_2_20': 'UNKNOWN',
              'status': 'conditional arithmetic only; no whole-system security certificate'}
    (dest / 'conditional-ledger.json').write_text(json.dumps(encode(result), indent=2) + '\n')
    print(f'GEOMETRY n={n} a={a} lw={lw} q=2^256 collision_support=q-2 alpha0_support=q-1')
    print(f'SHOUT_BOUND 3*{a}/(q-2)+{8*n+2*a+2*lw+1}/q')
    print(f'OPENING_STATISTICAL_UNITS G={4*fields["l_G"]-14} ROM={4*fields["l_ROM"]-14} RAM0={4*fields["l_RAM0"]-14}')
    print('SHOUT_CONDITIONAL_LEDGER_RECOMPUTED; END_TO_END_OPEN')


if __name__ == '__main__':
    main()
