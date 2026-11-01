#!/usr/bin/env python3
"""Carry a cyclic5lane row basis through all24theta/rho/chi boundaries.

Enumerate all circulant5x5invertible binary row maps (15). Synthesize E L E^-1
jointly using rotation-aware Paar; conjugate chi exactly, with the known lane
complement mask carried through the linear map. Encode input and decode output
are charged once. The reported DAG cost excludes register allocation and is
only an optimistic component candidate; there is no native guest claim.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import random
from functools import reduce
from algebra import DAG,MASK,RC,reference
from joint import target_terms,paar,frames_opt,evaluate,linear_ref,rotate_terms,maps

K=sum(1<<i for i in (1,2,8,12,17,20))


class RowDAG(DAG):
    def xor(self,a,b):
        terms=set();constant=0
        def visit(v):
            nonlocal constant
            op,*args=self.nodes[v]
            if op=='xor':visit(args[0]);visit(args[1])
            elif op=='const':constant^=args[0]
            elif v in terms:terms.remove(v)
            else:terms.add(v)
        visit(a);visit(b)
        values=sorted(terms)
        if constant:values.append(self.const(constant))
        if not values:return self.zero
        t=values[0]
        for value in values[1:]:t=self.node('xor',*sorted((t,value)))
        return t


def row(v,m):return [reduce(int.__xor__,[v[(x+k)%5]for k in range(5)if m>>k&1],0)for x in range(5)]
def transform(v,m):return sum([row(v[5*y:5*y+5],m)for y in range(5)],[])
def inverse(m):
    for q in range(1,32):
        if all(row(row([int(i==j)for i in range(5)],m),q)==[int(i==j)for i in range(5)]for j in range(5)):return q
    return None


def linear_terms(m,im):
    decoded=[{((i%5+k)%5+5*(i//5),0)for k in range(5)if im>>k&1}for i in range(25)]
    values=[]
    for s in target_terms():
        v=set()
        for i,r in s:v^=rotate_terms(decoded[i],r)
        values.append(v)
    return [reduce(set.__xor__,[values[(x+k)%5+5*y]for k in range(5)if m>>k&1],set())for y in range(5)for x in range(5)]


def gx(g,values):return reduce(g.xor,values,g.zero)
def grow(g,v,m):return [gx(g,[v[(x+k)%5]for k in range(5)if m>>k&1])for x in range(5)]


def chi_graph(m,im,p,q,choice,input_flip=0):
    g=RowDAG();u=[g.node('var',i)for i in range(5)];b=grow(g,u,im);out=[]
    b=[g.neg(v)if input_flip>>i&1 else v for i,v in enumerate(b)];p^=input_flip
    for i in range(5):
        j,k=(i+1)%5,(i+2)%5;neg1=1^(p>>j&1);neg2=p>>k&1
        flip=(p>>i&1)^(q>>i&1)
        if neg1==neg2:
            product=g.binary('or' if neg1 else 'and',b[j],b[k]);flip^=neg1
        else:
            use_or=choice>>i&1
            product=g.binary('or'if use_or else 'and',b[j],b[k])
            extra=b[j if neg2 else k] if not use_or else b[k if neg2 else j]
            product=g.xor(product,extra)
        v=g.xor(b[i],product)
        if flip:v=g.neg(v)
        out.append(v)
    return g,grow(g,out,m)


def chi_plain(v):return [v[i]^((~v[(i+1)%5])&v[(i+2)%5])for i in range(5)]


def conversions(m,im):
    g=DAG();v=[g.node('var',i)if i<4 else g.zero for i in range(5)]
    entry=g.cost(grow(g,v,m))['arithmetic']
    h=DAG();v=[h.node('var',i)for i in range(5)]
    exit=5*h.cost(grow(h,v,im))['arithmetic']
    # K can be folded into input representation: explicit nonzero lanes are
    # charged, even if another emitter could fuse some into initial operations.
    ek=transform([MASK if K>>i&1 else 0 for i in range(25)],m)
    return entry+sum(bool(x)for x in ek),exit+K.bit_count()


def run(m,im):
    terms=linear_terms(m,im);c=paar(0,terms);f,linear_cost=frames_opt(c,0)
    actual=maps(c)
    assert [rotate_terms(actual[i],r)for i,r in c['roots']]==terms
    for bit in range(1600):
        v=[0]*25;v[bit//64]=1<<(bit%64)
        assert evaluate(c,v)==transform(linear_ref(transform(v,im)),m)
    lk=linear_ref([MASK if K>>i&1 else 0 for i in range(25)])
    graphs=[];chi_cost=0;truth_tables=[]
    for y in range(5):
        p=sum(bool(lk[x+5*y])<<x for x in range(5));q=K>>(5*y)&31
        best=None
        for input_flip in range(32):
            for choice in range(32):
                g,roots=chi_graph(m,im,p,q,choice,input_flip);cost=g.cost(roots)['arithmetic']
                if best is None or cost<best[0]:best=(cost,g,roots,choice,input_flip)
        cost,g,roots,ch,fl=best;chi_cost+=cost;graphs.append((g,roots));table=[]
        for value in range(32):
            v=[value>>i&1 for i in range(5)];dec=row(v,im)
            raw=[dec[i]^(p>>i&1)for i in range(5)]
            expected=row([x^(q>>i&1)for i,x in enumerate(chi_plain(raw))],m)
            got=[x&1 for x in g.evaluate(roots,v)]
            assert got==[x&1 for x in expected],(m,y,value,ch)
            table.append(sum(x<<i for i,x in enumerate(got)))
        truth_tables.append(dict(row=y,input_mask=p,output_mask=q,cost=cost,choice=ch,input_flip=fl,table=table))
    rng=random.Random(20261101);states=[[0]*25,[MASK]*4+[0]*21]+[[rng.getrandbits(64)for _ in range(4)]+[0]*21 for _ in range(6)]
    for state in states:
        v=transform([x^(MASK if K>>i&1 else 0)for i,x in enumerate(state)],m)
        for rnd in range(24):
            b=evaluate(c,v);v=sum([g.evaluate(roots,b[5*y:5*y+5])for y,(g,roots)in enumerate(graphs)],[])
            for x in range(5):
                if m>>((-x)%5)&1:v[x]^=RC[rnd]
            decoded=[x^(MASK if K>>i&1 else 0)for i,x in enumerate(transform(v,im))]
            assert decoded==reference(state,rnd+1),(m,rnd)
    entry,exit=conversions(m,im)
    return dict(mask=m,inverse=im,linear_cost=linear_cost,chi_cost=chi_cost,
                entry_cost=entry,exit_cost=exit,iota_xors_per_round=m.bit_count(),
                nonsparse_round_without_constant_loads=linear_cost+chi_cost+m.bit_count(),
                lower_priced23rounds=23*(linear_cost+chi_cost+m.bit_count())+entry+exit,
                basis_bits=1600,truth_inputs=32,trace_states=len(states),trace_round_boundaries=24*len(states),
                truth_tables=truth_tables,circuit=c,frames=f,
                caveat='includes emitted encode/decode and conjugated chi, but register copies/spills, actual sparse round and ABI/constant-load costs still required; heuristic factoring, no optimum')


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    masks=[(m,inverse(m))for m in range(1,32)if inverse(m)is not None];assert len(masks)==15
    rows=[]
    for m,im in masks:
        r=run(m,im);rows.append(r)
        print(f'ROW_BASIS_CELL mask={m} inverse={im} linear={r["linear_cost"]} chi={r["chi_cost"]} round={r["nonsparse_round_without_constant_loads"]} boundary={r["entry_cost"]+r["exit_cost"]}',flush=True)
    a.out.write_text(json.dumps(dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                                  scope='all15invertible circulant row bases; one Paar seed0 per joint conjugated map; exact chi conjugation, all32localchoices; finite heuristic construction family',rows=rows),indent=2)+'\n')
    print('ROW_BASIS_PASS masks=15 basis_each=1600 truth_each=32 full24rounds_each=8')


if __name__=='__main__':main()
