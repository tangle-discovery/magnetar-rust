#!/usr/bin/env python3
"""Expand the sparse first round exactly into Boolean quadratic polynomials.

This searches a different basin from opaque product CSE: distributivity and
Boolean x*x=x expose cancellations that atom interning cannot see. Compute the
rank of all25*64 quadratic output parts, allowing arbitrary cross-bit XORs.
No circuit lower bound follows from the rank; nonlinear gate reuse is open.
"""
import argparse
from functools import reduce
import hashlib
import json
from pathlib import Path
import random
from algebra import RHO, RC, reference, MASK


def add(a,b):return a^b


def rot(a,n):
    return frozenset(tuple(sorted((i,(r+n)%64) for i,r in mon)) for mon in a)


def multiply(a,b):
    result=set()
    for aa in a:
        for bb in b:
            mon=tuple(sorted(set(aa)|set(bb)))
            if mon in result:result.remove(mon)
            else:result.add(mon)
    return frozenset(result)


def sparse_round():
    one=frozenset(((),))
    a=[frozenset((((i,0),),)) if i<4 else frozenset() for i in range(25)]
    c=[reduce(add,a[x::5]) for x in range(5)]
    d=[add(c[(x-1)%5],rot(c[(x+1)%5],1)) for x in range(5)]
    b=[frozenset()]*25
    for y in range(5):
        for x in range(5):b[y+5*((2*x+3*y)%5)]=rot(add(a[x+5*y],d[x]),RHO[x+5*y])
    a=[add(b[x+5*y],multiply(add(b[(x+1)%5+5*y],one),b[(x+2)%5+5*y]))
       for y in range(5) for x in range(5)]
    # RC0 is exactly1: a bit-specific constant, represented separately below.
    assert RC[0]==1
    return a


def evaluate(polys,words):
    from algebra import rol
    values=[]
    for p in polys:
        value=0
        for mon in p:
            term=MASK
            for i,r in mon:term &= rol(words[i],r)
            value ^=term
        values.append(value)
    values[0]^=1
    return values


def rank(vectors):
    pivots={};relations=[]
    for i,v in enumerate(vectors):
        relation=1<<i
        while v:
            pivot=v.bit_length()-1
            if pivot not in pivots:pivots[pivot]=(v,relation);break
            row,r=pivots[pivot];v^=row;relation^=r
        if not v:relations.append(relation)
    return len(pivots),relations


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    polys=sparse_round();rng=random.Random(0xB20261101)
    cases=[[0]*4,[MASK]*4]+[[rng.getrandbits(64) for _ in range(4)] for _ in range(64)]
    for words in cases:assert evaluate(polys,words)==reference(words+[0]*21,1)
    monomials={};vectors=[]
    for lane in polys:
        for r in range(64):
            indices=[]
            for mon in rot(lane,r):
                if len(mon)!=2:continue
                if mon not in monomials:monomials[mon]=len(monomials)
                indices.append(monomials[mon])
            vectors.append(sum(1<<i for i in indices))
    dimension,relations=rank(vectors)
    # Calibration: rank and dependency must both be recognized.
    assert rank([1,2,3])[0]==2 and len(rank([1,2,3])[1])==1
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                scope='exact first-round sparse-input quadratic parts and all64 cyclic shifts; no gate lower bound',
                cases=len(cases),rows=len(vectors),quadratic_monomials=len(monomials),rank=dimension,
                nullity=len(relations),relations_hex=[hex(r) for r in relations],
                polynomial_terms=[len(p) for p in polys],calibration_rank=2)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'SPARSE_QUADRATIC_PASS cases={len(cases)} rows={len(vectors)} rank={dimension} '
          f'nullity={len(relations)} calibration=2')


if __name__=='__main__':main()
