#!/usr/bin/env python3
"""Propagate zero-preserving chi complement masks through all round boundaries.

Build each of32row-mask chi circuits, resynthesize3->2cuts exactly, and search
the finite25bit mask dynamics restricted to rows achieving10instructions.
This can reject a zero-correction mask trajectory family; it cannot reject
representations with correction gates, other chi circuits or strict4096.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
from row_basis import chi_graph,chi_plain
from chi_windows import initial,op,resynthesize


def chi(p):return sum((v&1)<<i for i,v in enumerate(chi_plain([p>>i&1 for i in range(5)])))
def export(g,roots):
    reachable=g.reachable(roots);mapping={g.ones:5,g.zero:6};gates=[]
    for i,node in enumerate(g.nodes):
        if i not in reachable:continue
        name,*args=node
        if name=='var':mapping[i]=args[0]
        elif name=='const':continue
        else:
            assert name in ('xor','and','or')
            a,b=[mapping[j]for j in args];mapping[i]=7+len(gates)
            gates.append([a,b,{'xor':0,'and':1,'or':2}[name]])
    return gates,[mapping[i]for i in roots]


def linear_mask(k):
    c=[sum((k>>(x+5*y)&1)for y in range(5))%2 for x in range(5)];out=0
    for y in range(5):
        for x in range(5):
            bit=(k>>(x+5*y)&1)^c[(x-1)%5]^c[(x+1)%5]
            out|=bit<<(y+5*((2*x+3*y)%5))
    return out


def successor(p):
    k=sum(chi(p>>(5*y)&31)<<(5*y)for y in range(5))
    return linear_mask(k)


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args();rows=[]
    for mask in range(32):
        best=None
        for choice in range(32):
            g,r=chi_graph(1,1,mask,chi(mask),choice)
            if best is None or g.cost(r)['arithmetic']<best[0]:best=(g.cost(r)['arithmetic'],g,r)
        gates,roots=export(best[1],best[2]);result=resynthesize(gates,roots)
        # Direct packed5bit model checks every Boolean input of every circuit.
        vals=initial()
        for aa,bb,k in result['gates']:vals.append(op(vals[aa],vals[bb],k))
        for x in range(32):
            actual=sum((vals[r]>>x&1)<<i for i,r in enumerate(result['roots']))
            assert actual==chi(x^mask)^chi(mask)
        rows.append(dict(mask=mask,output_mask=chi(mask),before=best[0],cost=len(result['gates']),circuit=result))
    # Chi commutes with cyclic row permutations. Include the complete orbit of
    # every extracted circuit, avoiding a constructor-order artifact in masks.
    for original in list(rows):
        for shift in range(5):
            oldmask=original['mask'];mask=((oldmask<<shift)|(oldmask>>(5-shift)))&31 if shift else oldmask
            def rename(v):return (v+shift)%5 if v<5 else v
            gates=[[rename(aa),rename(bb),k]for aa,bb,k in original['circuit']['gates']]
            roots=[None]*5
            for i,r in enumerate(original['circuit']['roots']):roots[(i+shift)%5]=r
            vals=initial()
            for aa,bb,k in gates:vals.append(op(vals[aa],vals[bb],k))
            for x in range(32):
                assert sum((vals[r]>>x&1)<<i for i,r in enumerate(roots))==chi(x^mask)^chi(mask)
            if len(gates)<rows[mask]['cost']:
                rows[mask].update(cost=len(gates),circuit=dict(gates=gates,roots=roots,truth_inputs=32,
                                                             cyclic_source=oldmask,cyclic_shift=shift))
    eligible=[r['mask']for r in rows if r['cost']<=10]
    states={sum(v<<(5*y)for y,v in enumerate(t))for t in itertools.product(eligible,repeat=5)}
    cells=[];best=0;winner=None;cycle=False
    for start in sorted(states):
        seen={};p=start;path=[]
        while p in states and p not in seen and len(path)<24:
            seen[p]=len(path);path.append(p);p=successor(p)
        if len(path)>best:best=len(path);winner=path
        if p in seen:cycle=True;winner=path;best=24
        cells.append(dict(start=start,length=24 if p in seen else len(path),cycle=p in seen))
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                scope='32constructed row chi circuits and exact local resynthesis; all25bit masks with every row using <=10gate extracted circuit; zero additional output correction, fixed mask dynamics; no general bound',
                rows=rows,eligible_row_masks=eligible,states=len(states),cells=cells,
                longest_valid_prefix=best,cycle=cycle,winner=winner,
                caveat='entry inverse-linear mask conversion/output decode and register scheduling remain mandatory for any trajectory candidate; no full guest emitted')
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'MASK_DYNAMICS_PASS rows=32 truth_each=32 eligible={len(eligible)} states={len(states)} longest={best} cycle={cycle}')


if __name__=='__main__':main()
