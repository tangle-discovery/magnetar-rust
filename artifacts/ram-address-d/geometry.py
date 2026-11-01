#!/usr/bin/env python3
"""Exact RAM-stage degree/storage arithmetic from active verifier instances.

The field denominator is 2^256. This is a component bound, not a complete
security certificate or a substitute for the remaining virtual/PCS premises.
"""
import json
from pathlib import Path

def geometry(a, d, n):
    assert a % d == 0
    w = a // d
    # p=1: I2 once, I3 once, I1 twice. ph_expand declares every address
    # component on all k variables: use its allowed degree, not honest degree.
    identities = 4 * ((d + 1) * a + (d + 2) * n)
    binding = 2 * ((d + 1) * a + (d + 1) * n)
    onehot_sc = 2 * d * 4 * n
    nonempty_sc = 2 * d * (w + 2 * n)
    return dict(a=a, d=d, w=w, log_t=n,
        real_word_bits=29, dummy_word=(1 << 29) if a >= 30 else None,
        address_components=2*d, component_log_bits=n+w,
        component_packed_bytes=(2*d*(1 << (w+n)))//8,
        increment_packed_bytes=(64*(1 << n))//8,
        identity_round_degrees=dict(k=d+1, j=d+2, count=4),
        bitbind_round_degrees=dict(k=d+1, j=d+1, count=2),
        onehot_round_degrees=dict(j=4, count=2*d),
        nonempty_round_degrees=dict(k=1,j=2,count=2*d),
        sumcheck_degree_numerator=identities+binding+onehot_sc+nonempty_sc,
        onehot_collision_numerator_over_q_minus_2=2*d*3*w,
        onehot_cycle_test_numerator_over_q=2*d*n,
        gamma_batch_numerator_over_q=2,
        residual_point_bits=a+n, address_component_point_fields=w+n,
        field_bytes=32)

def main():
    rows = [geometry(a,d,n) for n in (3,12,20,22,24)
            for a,d in ((27,3),(30,3),(32,4))]
    data = dict(source='017746a9 + max32 geometry guard',
        field_order=str(1<<256), established_bits=0,target_bits=120,
        shared_query_count=149,shared_rate='1/8',
        scope='Allowed verifier degree and packed component bytes only; excludes virtual residual, PCS, initial-image and noninteractive composition.',
        rows=rows)
    native = Path(__file__).with_name('geometry-native.jsonl')
    if native.exists():
        data['native']=[json.loads(s) for s in native.read_text().splitlines()]
    print(json.dumps(data,indent=2))
    print('RAM_GEOMETRY_CHECK_PASS', file=__import__('sys').stderr)

if __name__ == '__main__': main()
