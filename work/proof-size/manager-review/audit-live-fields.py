#!/usr/bin/env python3
"""Source-bound audit of live memory-stage challenge types versus the ledger.

This is an executable source observation, not a forgery or a tight security
upper bound. It deliberately does not edit parameters or repair the protocol.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess

SOURCE = '5a0224f4b7f714699fd5c75c78426de6ec4e82cc'
CHECKS = {
    'crates/mprove/src/c3.rs': (
        'let mut regs = memwire::twist_stage_prove(',
        'memwire::twist_stage_verify(',
        'state_stage_verify(&mut ts, p.retired, 33, lt, &state_proof)',
        'shift_stage_verify(&mut ts, lt, &shift_proof)',
    ),
    'crates/mprove/src/memwire.rs': (
        'sc_verify_bound, BoundSc, OnehotSc',
        'pub(crate) type K = u128;',
        'pub(crate) fn challenge_fld(',
        'tr.challenge_field(d).0',
    ),
    'crates/mprove/src/memwire_stages.rs': (
        'sc_verify_bound, BoundSc',
        'StageClaim, K',
    ),
    'crates/mprove/src/memstages_stages.rs': (
        'type K = u128;',
        'pub rho: Vec<K>',
        'pub fn sc_verify_bound(',
        'tr.challenge_field(d).0',
        'let r = challenge_fld(tr, d);',
    ),
    'crates/mmem/src/dep/sumcheck.rs': (
        'use super::field::{',
        'pub struct RoundMsg(pub Vec<K>);',
    ),
    'crates/mmem/src/dep/field.rs': ('pub type K = u128;',),
    'docs/SOUNDNESS.md': (
        'Per D6 all Fiat-Shamir challenges and all sum-check arithmetic run over F256',
        'Every field-row term is coeff',
        'quoted in units of 2^-256',
    ),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, default=Path('repo'))
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    evidence = []
    for path, patterns in CHECKS.items():
        data = subprocess.check_output(['git', '-C', str(args.repo), 'show', SOURCE+':'+path])
        text = data.decode()
        matches = []
        for pattern in patterns:
            if pattern not in text:
                raise RuntimeError('source observation changed: '+path+': '+pattern)
            offset = text.index(pattern)
            matches.append({'pattern': pattern, 'line': text[:offset].count('\n')+1})
        evidence.append({'path': path, 'sha256': hashlib.sha256(data).hexdigest(),
                         'matches': matches})
    # Reprice only the listed pre-existing ledger coefficients at their actual
    # challenge field. This is a conservative union certificate, not an attack.
    units = {'TwistRegs': 1686, 'TwistRam': 2216, 'TapeScan': 588,
             'State': 20, 'RouterShift': 164, 'RouterStore': 192}
    result = {'result': 'LIVE_K128_LEDGER_MISMATCH', 'source': SOURCE,
              'observation': 'live memory/router sum-checks use K128; ledger claims allF256',
              'source_evidence': evidence, 'ledger_regime': 'log2_T=20',
              'existing_ledger_units_repriced_at_128': units,
              'coefficient_sum': sum(units.values()),
              'conservative_union_certificate_bits': 128-math.log2(sum(units.values())),
              'true_security_bits': 'UNKNOWN', 'demonstrated_forgery': False,
              'tape_and_shout_compact_engine': 'separate F256 path; not included here',
              'required_next_action': 'independent audit plus root-coordinated field/order repair',
              'parameter_changes': False}
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    print('LIVE_K128_LEDGER_MISMATCH source='+SOURCE+' units=4866 certificate_bits=115.751479395 true_security=UNKNOWN')


if __name__ == '__main__':
    main()
