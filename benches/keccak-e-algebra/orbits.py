#!/usr/bin/env python3
"""Rotation-aware nonlinear CSE beyond the sparse first round.

Canonicalize a product of two affine XOR forms over rotations of previous
nonlinear products. AND(~a,b) is expanded as b xor AND(a,b). A common rotation
is factored out of AND because rotation commutes with word-wise multiplication.
This exact formal normalization is not a Boolean circuit optimum.
"""
import argparse
from collections import Counter
from functools import reduce
import hashlib
import json
from pathlib import Path
import random
from algebra import MASK, RC, RHO, rol, reference


class Orbit:
    def __init__(self):
        self.products=[];self.intern={};self.hits=Counter();self.instructions=[]

    @staticmethod
    def zero():return ((),0)

    @staticmethod
    def var(i):return (((i,0),),0)

    @staticmethod
    def xor(a,b):return (tuple(sorted(set(a[0])^set(b[0]))),a[1]^b[1])

    @staticmethod
    def rot(a,n):
        return (tuple(sorted((i,(r+n)%64) for i,r in a[0])),rol(a[1],n))

    def product(self,a,b):
        if a==b:return a
        if a==self.zero() or b==self.zero():return self.zero()
        # Complement symmetry, for the fully complemented operands encountered
        # in chi. Arbitrary masks remain part of the product key.
        na=a[1]==MASK;nb=b[1]==MASK
        aa=(a[0],0) if na else a;bb=(b[0],0) if nb else b
        if aa==bb:result=aa
        else:
            # Trying all64 offsets is exact. For larger expressions pick every
            # offset occurring in the smallest-id atom of either operand:
            # one canonical term must acquire rotation0 in a minimal key.
            terms=aa[0]+bb[0]
            first=min(i for i,r in terms)
            shifts=sorted({r for i,r in terms if i==first})
            candidates=[(tuple(sorted((self.rot(aa,-s),self.rot(bb,-s)))),s) for s in shifts]
            key,s=min(candidates)
            if key in self.intern:
                atom=self.intern[key];self.hits['product_orbit_cse']+=1
            else:
                atom=4+len(self.products);self.intern[key]=atom;self.products.append(key)
            result=(((atom,s),),0)
        if na:result=self.xor(result,bb)
        if nb:result=self.xor(result,aa)
        if na and nb:result=self.xor(result,((),MASK))
        return result

    def evaluate(self,roots,words):
        vals=list(words)
        def expr(a):return reduce(int.__xor__,(rol(vals[i],r) for i,r in a[0]),a[1])
        for aa,bb in self.products:vals.append(expr(aa)&expr(bb))
        return [expr(a) for a in roots]


def build(rounds):
    g=Orbit();a=[g.var(i) if i<4 else g.zero() for i in range(25)];rows=[]
    for r in range(rounds):
        c=[reduce(g.xor,a[x::5]) for x in range(5)]
        d=[g.xor(c[(x-1)%5],g.rot(c[(x+1)%5],1)) for x in range(5)]
        b=[g.zero()]*25
        for y in range(5):
            for x in range(5):b[y+5*((2*x+3*y)%5)]=g.rot(g.xor(a[x+5*y],d[x]),RHO[x+5*y])
        a=[g.xor(b[x+5*y],g.product(g.xor(b[(x+1)%5+5*y],((),MASK)),b[(x+2)%5+5*y]))
           for y in range(5) for x in range(5)]
        a[0]=g.xor(a[0],((),RC[r]))
        rows.append(dict(round=r,products=len(g.products),hits=dict(g.hits),
                         state_terms=sum(len(v[0]) for v in a),max_lane_terms=max(len(v[0]) for v in a),
                         zero_lanes=sum(v==g.zero() for v in a),
                         distinct_lanes=len(set(a))))
    return g,a,rows


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--rounds',type=int,default=4);args=p.parse_args()
    # Calibration: the same product at a common rotated offset must be shared.
    cal=Orbit();a,b=cal.var(0),cal.var(1)
    x=cal.product(a,b);y=cal.product(cal.rot(a,7),cal.rot(b,7))
    assert y==cal.rot(x,7) and len(cal.products)==1 and cal.hits['product_orbit_cse']==1
    g,roots,rows=build(args.rounds)
    rng=random.Random(0xA20261101)
    cases=[[0]*25,[MASK]*4+[0]*21]+[[rng.getrandbits(64) for _ in range(4)]+[0]*21 for _ in range(64)]
    for s in cases:assert g.evaluate(roots,s[:4])==reference(s,args.rounds)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                scope='rotation-equivariant nonlinear atom/affine XOR normalization on stated sparse-input rounds',
                calibration_shared_products=1,rounds=args.rounds,cases=len(cases),rows=rows,
                products=len(g.products),hits=dict(g.hits))
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'NONLINEAR_ORBIT_PASS rounds={args.rounds} cases={len(cases)} '
          f'products={len(g.products)} shared={g.hits["product_orbit_cse"]} calibration=1')


if __name__=='__main__':main()
