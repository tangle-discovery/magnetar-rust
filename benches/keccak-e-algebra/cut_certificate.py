#!/usr/bin/env python3
"""Exact local XOR/rotate lower bound, not a full-RV64I/Keccak bound.

Cut inputs are independent ordinary words a,b,p,q. Outputs are
ROL(a^p^ROL(q,1),3), ROL(b^p^ROL(q,1),36). Quotient coefficient maps by
unrotated input terms. With at most two rotate gates, this quotient is spanned
by their two results. Targets have rank2, forcing the first rotate's nonzero
signature into their3nonzero span elements. Exhaust every first rotate:
all15nonzero subsets of4inputs, all63nonzero amounts. None qualifies.

At least3XOR gates are also needed: outputs each involve3distinct input words
and their union is4. With <=2XORs, either no wire has3inputs, or only descendants
of the second XOR do, and all share one set of at most3input words. Rotations
do not change those input supports. Thus this gate family costs >=3*3+3=12.
No claim covers raw shifts/OR/AND, different cuts, representation changes,
full rounds, or the strict4096 feasibility question.
"""
import argparse
import hashlib
import json
from pathlib import Path
from algebra import rol


def vector(terms):return sum(1<<(64*i+r)for i,r in terms)
def nonconstant(v):return v&~sum(1<<(64*i)for i in range(4))
def rank(vectors):
    rows={}
    for v in vectors:
        while v:
            p=v.bit_length()-1
            if p not in rows:rows[p]=v;break
            v^=rows[p]
    return len(rows)


def certify(qoffset):
    t1=vector([(0,3),(2,3),(3,(3+qoffset)%64)])
    t2=vector([(1,36),(2,36),(3,(36+qoffset)%64)])
    targets=[nonconstant(t1),nonconstant(t2)]
    assert rank(targets)==2
    span=set([targets[0],targets[1],targets[0]^targets[1]])
    rows=[];hits=[]
    for subset in range(1,16):
        for amount in range(1,64):
            v=vector([(i,amount)for i in range(4)if subset>>i&1])
            hit=nonconstant(v)in span
            rows.append(dict(subset=subset,amount=amount,nonconstant_signature_hex=hex(nonconstant(v)),compatible=hit))
            if hit:hits.append([subset,amount])
    # The known12instruction witness is separately checked on every256bits.
    for bit in range(256):
        x=[0]*4;x[bit//64]=1<<(bit%64)
        d=x[2]^rol(x[3],qoffset)
        actual=[rol(x[0]^d,3),rol(x[1]^d,36)]
        def evalmap(v):
            result=0
            for i in range(4):
                for r in range(64):
                    if v>>(64*i+r)&1:result^=rol(x[i],r)
            return result
        assert actual==[evalmap(t1),evalmap(t2)]
    return dict(qoffset=qoffset,rank=2,cells=len(rows),compatible_first_rotates=hits,
                targets_hex=[hex(t1),hex(t2)],rows=rows,basis_bits=256)


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    good=certify(0);result=certify(1)
    assert good['compatible_first_rotates'] and not result['compatible_first_rotates']
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                status='proved_for_stated_cut_gate_family',scope='independent4word cut; XOR and whole-word cyclic rotations only, no arbitrary shifts/AND/OR; free constants do not affect linear signatures',
                calibration=good,certificate=result,min_rotates=3,min_xors=3,min_instructions=12,known_upper_bound=12,
                caveat='does not constrain nonstandard representations or imply4096 impossible')
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print('CUT_CERTIFICATE_PASS cells=945 target_rank=2 compatible=0 calibration_hits='+str(len(good['compatible_first_rotates']))+' basis=256 xor_rotate_optimum=12')


if __name__=='__main__':main()
