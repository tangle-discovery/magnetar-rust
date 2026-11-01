#!/usr/bin/env python3
"""Byte anatomy and source prerequisites, without changing protocol parameters."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

HERE=Path(__file__).resolve().parent


def anatomy(p):
    b=p.read_bytes()
    assert b[:4]==b'MAGP'
    offset=16
    sections=[]
    names=['request','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']
    for name in names:
        size=struct.unpack_from('<I',b,offset)[0]
        offset+=4
        assert offset+size<=len(b)
        sections.append({'name':name,'offset':offset,'bytes':size})
        offset+=size
    assert offset==len(b)
    assert 16+4*len(sections)+sum(s['bytes'] for s in sections)==len(b)
    return {'bytes':len(b),'sections':sections}


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--source',type=Path,required=True);args=ap.parse_args()
    src=args.source.resolve()
    files=['crates/mpcs/src/rs.rs','crates/mpcs/src/evalarg.rs','crates/mpcs/src/params.rs',
           'crates/mprove/src/c3.rs','crates/mprove/src/memstages.rs','crates/marith/src/layout.rs']
    anchors={'crates/mpcs/src/evalarg.rs':['fn lag_level_sum_tensor','fn lag_level_sum_lagrange'],
             'crates/mpcs/src/rs.rs':['pub enum PcsBasis','pub fn lagrange_row'],
             'crates/mprove/src/c3.rs':['let pcs = open_prepared_pcs','crate::pcs::open_bit_table_claims(',
                'crate::pcs::verify_bit_table_claims('],
             'crates/mprove/src/memstages.rs':['pub fn fresh_point'],
             'crates/mpcs/src/params.rs':['pub fn params_for_log_len_lagrange']}
    sources={}
    for rel in files:
        b=(src/rel).read_bytes();lines=b.decode().splitlines()
        sources[rel]={'sha256':hashlib.sha256(b).hexdigest(), 'anchors':[
            {'line':i+1,'text':line.strip()} for i,line in enumerate(lines)
            if any(a in line for a in anchors.get(rel,[]))]}
    result={'source_commit':'f1b9fcf3122136e84f94ad21f80607b042316412',
            'sources':sources,'proofs':{str(k):anatomy(HERE/f'e{k}/jail/proof.bin') for k in [12,14]},
            'observations':[
                'Tensor terminal row contribution loops over queries and k factors; no 2^k row materialization in lag_level_sum_tensor.',
                'The retained Lagrange path materializes a rational-fold domain; ROM/RAM0 commitments use that basis.',
                'Production C3 separately calls one main opening and ROM plus RAM0 bit-table openings.',
                'memstages fresh_point returns Vec<K> and draws challenge_field; F256 rounds alone do not establish full support.',
                'The current committed virtual-segment discharge and single-total-evaluation construction obligations remain open.'
            ],
            'interpretation':'Route A has a concrete factored algorithm for one formerly linear term. Whole verifier growth still requires the e20 endpoint and cannot be inferred from this source audit.',
            'next_routes':[
                {'route':'same-binary e20 endpoint','state':'pending external capsule','action':'reuse prover-rate proof; no duplicate e20 prove'},
                {'route':'single total evaluation argument','state':'required construction prerequisite','owner':'prover-rate/root; no shared edit here'},
                {'route':'uncommitted virtual consumers','state':'required construction prerequisite','owner':'prover-rate/root'},
                {'route':'full tape support and NI composition','state':'required security prerequisite','owner':'proof-size/root'},
                {'route':'kernel microtuning','state':'skipped','reason':'required regime/parameter gaps remain'}]}
    (HERE/'construction-diagnostics.json').write_text(json.dumps(result,indent=2)+'\n')
    print('ANATOMY_CONSERVATION_PASS e12/e14; FULL_GROWTH_UNKNOWN; CONSTRUCTION_PREREQUISITES_OPEN')


if __name__=='__main__':main()
