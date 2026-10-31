#!/usr/bin/env python3
"""Exact arithmetic on the inherited declared soundness ledger, NOT its proof.

Scope: fibonacci-scale a_rom=6, RAM0 words=2^7, T<=2^20. This reproduces a
conservative full sum conditional on docs/SOUNDNESS.md's reduction coverage,
FS treatment and declared ROM/QROM digest-equation model. Those mathematical
assumptions are not established by parsing a proof and remain separate gates.
"""
import argparse
from fractions import Fraction
import hashlib
import json
import math
import re
from pathlib import Path
import struct

from wire_anatomy import parse, require


def evaluate(report, vk):
    require(report['log2_T'] <= 20, 'ledger arithmetic scoped to T<=2^20')
    require(struct.unpack('<I', vk[75:79])[0] == 6 and
            struct.unpack('<I', vk[115:119])[0] == 7, 'ledger arithmetic benchmark scope')
    # Conservative memory upper price from the EQM ledger (8,877), above
    # both old pre-EQM 7,218 and current RS-0 6,948. Add VS explicitly;
    # historical outer dimension 14 bounds current 13 at this fixed shape.
    memory_units = 8877
    vs_units = 6 * (report['log2_T'] + 14) + 2 * 14
    pcs_units = 0
    digests = 0
    for dims in report['dims'].values():
        bit_log = sum(dims[0]) + 7
        levels = len(dims)
        # batch + pair-packed ring switch + evaluation-field terms
        pcs_units += ((2 * bit_log + 1) + (2 * (bit_log - 8) + 2) +
                      (2 * dims[0][0] + 149 * levels + (levels - 1) + 2))
        # Include leaf as well as internal-node equations, including fully
        # revealed levels; this is stricter than the old partial-depth sum.
        digests += sum(min(149, 1 << (mu + 3)) * (mu + 4) for mu, _ in dims)
        digests += 2 * levels
    fs_multiplier = 2048  # declared envelope's <2^11, rounded upward
    field = Fraction((memory_units + vs_units + pcs_units) * fs_multiplier, 2**256)
    merkle = Fraction(digests, 2**256)
    proximity = Fraction(report['partial_levels'] * 9**149, 16**149)
    full = field + merkle + proximity
    require(full <= Fraction(1, 2**120), 'conditional full ledger exceeds 2^-120')
    corner = Fraction(10 * 9**149, 16**149) + field + Fraction(40000, 2**256)
    require(corner <= Fraction(1, 2**120), 'ten-level arithmetic fails')
    def frac(f):
        return dict(numerator=str(f.numerator), denominator=str(f.denominator))
    actual_twist = {}
    for stage in ['TwistRegs', 'TwistRam', 'TapeScan']:
        actual_twist[stage] = sum(s['bytes'] // 32 - 1 for s in report['spans']
            if s['kind'] == 'field256' and s['component'].startswith(stage + '/')
            and re.search(r'\.round\[\d+\]\.values$', s['component']))
    # This prices only serialized Twist round polynomials at the ACTUAL
    # challenge field. It is not a complete repaired ledger. A sum above
    # the target does not prove an attack; it exposes failed certification.
    live_twist_union = Fraction(sum(actual_twist.values()), 2**128)
    partial_live_sum = live_twist_union + proximity + merkle
    return dict(verdict='NOMINAL LEDGER ARITHMETIC PASS; LIVE SECURITY NOT ESTABLISHED',
                memory_upper_units=memory_units,
                vs_upper_units=vs_units, pcs_upper_units=pcs_units,
                fs_field_multiplier_upper=fs_multiplier, digest_equations_upper=digests,
                partial_levels=report['partial_levels'], nominal_ledger_sum=frac(full),
                nominal_ledger_bits_approx=-math.log2(full), nominal_sum_le_2_neg_120=True,
                envelope_ten_level_bits_approx=-math.log2(corner),
                field_term=frac(field), merkle_ROM_term=frac(merkle),
                proximity_term=frac(proximity),
                assumption_coverage_verdict='FAIL: live memwire Twist challenges are GF(2^128), '
                    'not the GF(2^256) field priced by inherited ledger',
                live_twist_round_degree_units=actual_twist,
                live_twist_round_union=frac(live_twist_union),
                live_partial_sum_bits_approx=-math.log2(partial_live_sum),
                live_partial_sum_le_2_neg_120=partial_live_sum <= Fraction(1, 2**120),
                live_full_security_verdict='NOT ESTABLISHED: mixed-field and transcript gates open',
                security_effect='none; no protocol or parameter change')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('proof', type=Path)
    ap.add_argument('--vk', type=Path, required=True)
    a = ap.parse_args()
    vk = a.vk.read_bytes()
    report = parse(a.proof.read_bytes(), vk)
    result = evaluate(report, vk)
    result['proof_sha256'] = report['proof_sha256']
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
