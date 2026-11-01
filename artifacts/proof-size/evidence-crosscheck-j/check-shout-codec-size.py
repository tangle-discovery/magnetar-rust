#!/usr/bin/env python3
"""Check Shout bytes with an explicit source-bound ten/eleven-section format.

Counts come from decoded framing; this checks size, not proof validity. General
formula applies only while the checked degrees/final-factor inventory holds.
"""
import argparse
import json
from pathlib import Path
import struct


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('proof', type=Path)
    ap.add_argument('--format', required=True, choices=['prebudget-ten', 'budget-eleven'],
                    help='Outer version=1 alone cannot distinguish these source formats.')
    args = ap.parse_args()
    b = args.proof.read_bytes()
    assert len(b) >= 16 and b[:4] == b'MAGP'
    version, log_t, retired = struct.unpack_from('<III', b, 4)
    assert version == 1
    offset = 16
    sections = []
    has_budget = args.format == 'budget-eleven'
    for _ in range(11 if has_budget else 10):
        assert offset + 4 <= len(b), 'truncated outer length'
        size, = struct.unpack_from('<I', b, offset)
        start = offset + 4
        assert start + size <= len(b)
        sections.append((start, size))
        offset = start + size
    assert offset == len(b)
    requested_cycles = None
    if has_budget:
        budget_start, budget_size = sections[0]
        assert budget_size == 4, 'requested-cycle payload must be u32'
        requested_cycles, = struct.unpack_from('<I', b, budget_start)
        assert 0 < retired <= requested_cycles, 'invalid requested/retired budget'
    start, size = sections[9 if has_budget else 8]
    data = b[start:start+size]
    count, = struct.unpack_from('<I', data)
    assert count == 2, 'requires repaired two-sumcheck Shout format'
    offset, scs = 4, []
    for coefficients, finals_expected in [(5, 7), (3, 21)]:
        length, = struct.unpack_from('<I', data, offset)
        offset += 4
        end = offset + length
        rounds, = struct.unpack_from('<I', data, offset)
        offset += 4
        for _ in range(rounds):
            n, = struct.unpack_from('<I', data, offset)
            offset += 4
            assert n == coefficients, 'formula degree premise changed'
            offset += 32 * n
        finals, = struct.unpack_from('<I', data, offset)
        offset += 4 + 32 * finals
        assert finals == finals_expected, 'formula terminal inventory changed'
        assert offset == end <= len(data)
        assert length == 8 + 4*rounds + 32*(coefficients*rounds+finals)
        scs.append({'rounds':rounds,'coefficients_per_round':coefficients,
                    'final_factors':finals,'bytes':length})
    assert offset == len(data)
    assert scs[0]['rounds'] == log_t
    address_and_column_bits = scs[1]['rounds'] - log_t
    assert address_and_column_bits >= 0
    formula = 924 + 264*log_t + 100*address_and_column_bits
    assert formula == len(data)
    print(json.dumps({'format':args.format,'outer_version':version,
                      'requested_cycles':requested_cycles,
                      'log2_t':log_t,'retired':retired,'scs':scs,
                      'address_and_column_bits':address_and_column_bits,
                      'shout_bytes':len(data),'formula_bytes':formula,
                      'formula':'924 + 264*log2(T) + 100*(address_bits+column_bits)',
                      'scope':'serialized codec counts, conditional on checked shape; not a theorem'}))
    print('SHOUT_CODEC_SIZE_FORMULA_PASS')


if __name__ == '__main__':
    main()
