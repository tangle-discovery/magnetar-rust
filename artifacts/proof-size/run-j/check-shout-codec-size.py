#!/usr/bin/env python3
"""Check the repaired two-sumcheck Shout byte formula on an actual proof.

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
    args = ap.parse_args()
    b = args.proof.read_bytes()
    assert b[:4] == b'MAGP'
    version, log_t, retired = struct.unpack_from('<III', b, 4)
    assert version == 1
    offset = 16
    sections = []
    for _ in range(10):
        size, = struct.unpack_from('<I', b, offset)
        start = offset + 4
        assert start + size <= len(b)
        sections.append((start, size))
        offset = start + size
    assert offset == len(b)
    start, size = sections[8]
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
    print(json.dumps({'log2_t':log_t,'retired':retired,'scs':scs,
                      'address_and_column_bits':address_and_column_bits,
                      'shout_bytes':len(data),'formula_bytes':formula,
                      'formula':'924 + 264*log2(T) + 100*(address_bits+column_bits)',
                      'scope':'serialized codec counts, conditional on checked shape; not a theorem'}))
    print('SHOUT_CODEC_SIZE_FORMULA_PASS')


if __name__ == '__main__':
    main()
