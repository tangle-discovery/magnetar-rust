#!/usr/bin/env python3
"""Exact arithmetic for the conditional joint PCS argument, never a full NI certificate."""
import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
SOURCE_FILES = [
    'crates/mfield/src/lib.rs', 'crates/mfield/src/tower256.rs',
    'crates/mhash/src/transcript.rs', 'crates/mhash/src/merkle.rs',
    'crates/mpcs/src/evalarg.rs', 'crates/mpcs/src/evalarg/total.rs',
    'crates/mpcs/src/params.rs', 'crates/mpcs/src/commit.rs',
    'crates/mpcs/src/rs.rs', 'crates/mpcs/src/tower.rs',
    'crates/mpcs/src/mosaic.rs', 'crates/mpcs/src/ringswitch.rs',
    'crates/mprove/src/pcs.rs', 'crates/mprove/src/pcs/total.rs',
    'crates/mprove/src/c3.rs', 'crates/mprove/src/preprocess.rs',
    'artifacts/noninteractive-b/extractor.rs',
    'artifacts/noninteractive-d/joint-extractor.rs',
    'crates/mpcs/tests/noninteractive_joint_d.rs',
]

def integer(value, name):
    if type(value) is not int or value < 0:
        raise ValueError(f'{name} must be a nonnegative integer')
    return value

def bound(levels, queries, rate_log, field_numerator, field_bits):
    for name, v in [('levels', levels), ('queries', queries), ('rate_log', rate_log),
                    ('field_numerator', field_numerator), ('field_bits', field_bits)]:
        integer(v, name)
    if queries == 0 or rate_log not in [2, 3, 4] or field_bits not in [128, 256]:
        raise ValueError('unsupported challenge/query regime')
    base = Fraction((1 << rate_log)+1, 1 << (rate_log+1))
    return levels*base**queries + Fraction(field_numerator, 1 << field_bits)

def decisive(x):
    return x <= Fraction(1, 1 << 120)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native-log', type=Path, default=ROOT/'artifacts/noninteractive-d/joint-native.log')
    ap.add_argument('--out', type=Path, default=ROOT/'artifacts/noninteractive-d/pcs-ledger.json')
    ap.add_argument('--require-full', action='store_true')
    args = ap.parse_args()
    raw = args.native_log.read_text()
    lines = [s.removeprefix('JOINT_SHAPE_INVENTORY ') for s in raw.splitlines()
             if s.startswith('JOINT_SHAPE_INVENTORY ')]
    if len(lines) != 1 or 'test result: ok. 3 passed; 0 failed;' not in raw:
        raise ValueError('missing or incomplete native inventory/controls')
    native = json.loads(lines[0])
    if native['triples'] != 31**3 or (native['min_n'], native['max_n']) != (6,36):
        raise ValueError('wrong canonical geometry coverage')
    params = (ROOT/'crates/mpcs/src/params.rs').read_text()
    for key, const in [('queries','QUERIES'),('log_inv_rate','LOG_INV_RATE')]:
        m = re.search(r'pub const '+const+r':\s*\w+\s*=\s*(\d+)\s*;',params)
        if m is None or native[key] != int(m[1]):
            raise ValueError('native parameters disagree with current source')
    levels = integer(native['max_partial_levels'], 'levels')
    field = integer(native['max_field_numerator'], 'field_numerator')
    if not 1 <= levels <= 7 or field == 0:
        raise ValueError('invalid conditional term inventory')
    epsilon = bound(levels,native['queries'],native['log_inv_rate'],field,256)
    if not decisive(epsilon):
        raise ValueError('conditional PCS bound does not meet 2^-120')
    # Negative controls target missing quantities and regimes, not implementation syntax.
    rejected = 0
    for args_bad in [(levels,149,3,None,256),(levels,float('nan'),3,field,256),
                     (levels,149,3,field,-1),(True,149,3,field,256)]:
        try: bound(*args_bad)
        except ValueError: rejected += 1
        else: raise AssertionError('accepted malformed arithmetic')
    assert not decisive(bound(levels,147,3,field,256)); rejected += 1
    assert not decisive(bound(levels,149,3,field,128)); rejected += 1
    assert not decisive(bound(13,149,3,field,256)); rejected += 1
    # Test the no-query-event boundary independently using exact combinations.
    cases = 0
    for mu in range(6):
        for rate in [2,3,4]:
            k=1 << mu; n=k << rate; t=(n-k)//2
            for q in [1,min(5,n),n]:
                miss=Fraction(math.comb(n-t-1,q) if q <= n-t-1 else 0,math.comb(n,q))
                assert miss <= Fraction(n+k,2*n)**q
                if q==n: assert miss==0
                cases += 1
    receipt = {
        'scope':'Conditional public-coin classical full-oracle PCS only; no full-system or NI certificate',
        'baseline_candidate':'e928eeb78f175168a0f96ca89fbf824ccdee9c03',
        'native':native,
        'query_term':{'numerator':str((levels*Fraction(9,16)**149).numerator),
                      'denominator':str((levels*Fraction(9,16)**149).denominator)},
        'field_term':{'numerator':str(field),'denominator':str(1 << 256)},
        'conditional_total':{'numerator':str(epsilon.numerator),'denominator':str(epsilon.denominator),
                             'display_bits':-math.log2(epsilon)},
        'at_most_2_to_minus_120':True,
        'negative_controls_rejected':rejected,'exact_query_cases':cases,
        'full_system_established_bits':0,'target_bits':120,
        'open_premises':[
            'immutable classical full row-oracle extraction from the actual Merkle/hash interface',
            'fresh post-commitment E low-fold coordinates from the preceding reductions',
            'global C3 reduction prefix relations, virtual consumers and witness reconstruction',
            'strong/relaxed RBR mapping for the actual counter-expanded rejection sampler',
            'complete instantiated ROM/QROM compiler with all adversarial resource dependence',
        ],
        'hashes':{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in SOURCE_FILES},
        'native_log_sha256':hashlib.sha256(args.native_log.read_bytes()).hexdigest(),
    }
    args.out.write_text(json.dumps(receipt,indent=2)+'\n')
    print(f'CONDITIONAL_PCS_LEDGER_PASS levels={levels} geometries={native["triples"]} bits={-math.log2(epsilon):.12f} canaries={rejected} exact_query_cases={cases}')
    print('FULL_CERTIFICATE_OPEN established_bits=0 target_bits=120 adversary_query_cap=UNSPECIFIED')
    if args.require_full:
        return 1
    return 0

if __name__ == '__main__':
    try: sys.exit(main())
    except (ValueError,KeyError,AssertionError) as e:
        print('PCS_LEDGER_REJECT '+str(e),file=sys.stderr);sys.exit(2)
