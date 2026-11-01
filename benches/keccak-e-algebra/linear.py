#!/usr/bin/env python3
"""XOR-only straight-line synthesis of theta with explicit rotate inputs.

Each C[x] must be available for the five rotate1 nodes. Synthesizing the XOR
portion treats those five rotated parities as independent inputs, so its
equivalence is stronger than needed. This is one greedy cancellation-free
factoring method (Paar-style pair frequency), not an optimum or lower bound.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random


def targets():
    c=[sum(1 << (x+5*y) for y in range(5)) for x in range(5)]
    d=[c[(x-1)%5] ^ (1 << (25+(x+1)%5)) for x in range(5)]
    return c+[d[x] ^ (1 << (x+5*y)) for y in range(5) for x in range(5)]


def greedy(outputs,ninputs,seed):
    sets=[{i for i in range(ninputs) if (v>>i)&1} for v in outputs]
    vectors=[1<<i for i in range(ninputs)];gates=[];rng=random.Random(seed)
    while True:
        counts=Counter()
        for s in sets:
            items=sorted(s)
            for j,a in enumerate(items):
                for b in items[j+1:]:counts[a,b]+=1
        if not counts:break
        best=max(counts.values())
        if best<2:break
        pair=rng.choice(sorted(p for p,n in counts.items() if n==best))
        a,b=pair;k=len(vectors);vectors.append(vectors[a]^vectors[b]);gates.append([a,b])
        for s in sets:
            if a in s and b in s:s.difference_update(pair);s.add(k)
    roots=[]
    for s in sets:
        s=sorted(s)
        if not s:raise ValueError('zero target outside current scope')
        root=s[0]
        for v in s[1:]:
            k=len(vectors);vectors.append(vectors[root]^vectors[v]);gates.append([root,v]);root=k
        roots.append(root)
    assert [vectors[i] for i in roots]==outputs
    return dict(gates=gates,roots=roots,count=len(gates))


def conventional():
    vectors=[1<<i for i in range(30)];gates=[]
    def xor(a,b):
        gates.append([a,b]);vectors.append(vectors[a]^vectors[b]);return len(vectors)-1
    def chain(vals):
        a=vals[0]
        for b in vals[1:]:a=xor(a,b)
        return a
    c=[chain([x+5*y for y in range(5)]) for x in range(5)]
    d=[xor(c[(x-1)%5],25+(x+1)%5) for x in range(5)]
    roots=c+[xor(x+5*y,d[x]) for y in range(5) for x in range(5)]
    assert [vectors[i] for i in roots]==targets()
    assert len(gates)==50
    return dict(gates=gates,roots=roots,count=len(gates))


def component_verify(circuit):
    # For this linear XOR component, all30 basis inputs are a complete proof.
    for b in range(30):
        vals=[int(i==b) for i in range(30)]
        for a,c in circuit['gates']:vals.append(vals[a]^vals[c])
        assert [vals[r] for r in circuit['roots']]==[(t>>b)&1 for t in targets()]


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--trials',type=int,default=256);args=p.parse_args()
    base=conventional();component_verify(base)
    # Calibration has a shared pair, and must improve6 XORs to4.
    calibration=greedy([0b111,0b1011,0b10011],5,0)
    assert calibration['count']==4
    rows=[];best=None
    for seed in range(args.trials):
        c=greedy(targets(),30,seed);component_verify(c)
        rows.append(dict(seed=seed,xors=c['count'],rotates=5,rv64i_component_cost=c['count']+15))
        if best is None or c['count']<best['count']:best=c
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                scope='Paar pair-frequency cancellation-free greedy factoring; stated seeds only; no optimality claim',
                calibration_xors=calibration['count'],baseline_xors=50,baseline_rotates=5,
                baseline_instructions=65,basis_inputs=30,best=best,rows=rows)
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'THETA_SYNTHESIS_PASS trials={args.trials} basis=30 baseline=65 best={best["count"]+15} '
          f'calibration=4 scope=greedy_pair_factoring')


if __name__=='__main__':main()
