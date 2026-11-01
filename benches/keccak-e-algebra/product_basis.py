#!/usr/bin/env python3
"""Quadratic chi synthesis by enumerated product subspaces and seeded bases.

Enumerates every unordered pair of nonzero5variable linear forms whose
quadratic product lies in the5dimensional target quadratic span. Then samples
independent5product bases, affine polarities and AND/OR choices. Exact ANF
identities determine the remaining affine output network. Paar factors both
linear layers; all32truth inputs validate every extracted circuit. This is a
restricted two-layer quadratic construction search, not Boolean optimality.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import random
from linear import greedy
from row_basis import inverse,row,chi_plain,K
from joint import linear_ref
from algebra import MASK

ONES=(1<<32)-1
MONOMIALS=[(1<<a)|(1<<b)for a in range(5)for b in range(a+1,5)]


def linear_table(m):return sum(((m&x).bit_count()%2)<<x for x in range(32))
def anf(t):
    a=[t>>x&1 for x in range(32)]
    for i in range(5):
        for x in range(32):
            if x>>i&1:a[x]^=a[x^(1<<i)]
    return sum(v<<i for i,v in enumerate(a))
def quad(t):
    a=anf(t);assert not any(a>>x&1 for x in range(32)if x.bit_count()>2)
    return sum((a>>x&1)<<i for i,x in enumerate(MONOMIALS))


def targets(m,im,p,q):
    values=[]
    for x in range(32):
        dec=row([x>>i&1 for i in range(5)],im)
        raw=[dec[i]^(p>>i&1)for i in range(5)]
        out=row([v^(q>>i&1)for i,v in enumerate(chi_plain(raw))],m)
        values.append(sum((v&1)<<i for i,v in enumerate(out)))
    return [sum((v>>i&1)<<x for x,v in enumerate(values))for i in range(5)]


def span_map(vectors):
    result={0:0}
    for i,v in enumerate(vectors):
        for old,c in list(result.items()):result.setdefault(old^v,c^(1<<i))
    return result


def evaluate_linear(c,values):
    for a,b in c['gates']:values.append(values[a]^values[b])
    return [values[i]for i in c['roots']]


def solve(tables,trials,seed):
    rng=random.Random(seed);qs=[quad(t)for t in tables];span=span_map(qs);assert len(span)==32
    groups=defaultdict(list)
    for a in range(1,32):
        for b in range(a+1,32):
            signature=quad(linear_table(a)&linear_table(b))
            if signature and signature in span:groups[signature].append((a,b))
    best=None
    for trial in range(trials):
        sigs=list(groups);rng.shuffle(sigs);basis=[];bs={0:0}
        for v in sigs:
            if v not in bs:
                basis.append(v);bs=span_map(basis)
                if len(basis)==5:break
        assert len(bs)==32
        forms=[];products=[];product_tables=[]
        for sig in basis:
            a,b=rng.choice(groups[sig]);a|=rng.randrange(2)<<5;b|=rng.randrange(2)<<5
            aa=linear_table(a&31)^(ONES if a>>5 else 0);bb=linear_table(b&31)^(ONES if b>>5 else 0)
            op=rng.randrange(2);product_tables.append(aa&bb if op==0 else aa|bb)
            forms.extend((a,b));products.append([a,b,op])
        unique=list(dict.fromkeys(forms));pre=greedy(unique,6,trial)
        coefficients=[]
        for t,sig in zip(tables,qs):
            comb=bs[sig];res=t
            for i,v in enumerate(product_tables):
                if comb>>i&1:res^=v
            ar=anf(res);assert all(not(ar>>x&1)for x in range(32)if x.bit_count()>1)
            coeff=sum((ar>>(1<<i)&1)<<i for i in range(5))|(comb<<5)|((ar&1)<<10)
            assert coeff;coefficients.append(coeff)
        post=greedy(coefficients,11,trial);cost=pre['count']+5+post['count']
        # Independent evaluation of every extracted pre/product/post circuit.
        for x in range(32):
            bits=[x>>i&1 for i in range(5)]
            prevalues=evaluate_linear(pre,bits+[1]);byform=dict(zip(unique,prevalues))
            pv=[byform[a]&byform[b]if op==0 else byform[a]|byform[b]for a,b,op in products]
            out=evaluate_linear(post,bits+pv+[1])
            assert out==[t>>x&1 for t in tables]
        if best is None or cost<best['cost']:
            best=dict(cost=cost,trial=trial,pre=pre,forms=unique,products=products,post=post)
    return dict(trials=trials,eligible_quadratic_signatures=len(groups),
                eligible_linear_form_pairs=sum(map(len,groups.values())),quadratic_rank=5,
                best=best,truth_inputs_per_candidate=32)


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--trials',type=int,default=256);a=p.parse_args()
    # The11instruction external comparator must satisfy all32inputs exactly.
    witness=[[1,2,2],[0,7,0],[2,3,1],[1,9,0],[3,4,2],[2,11,0],
             [0,4,1],[3,13,0],[0,5,0],[1,15,1],[4,16,0]]
    cal=targets(1,1,20,0)
    offset=[t&1 for t in cal];cal=[t^(ONES if bit else 0)for t,bit in zip(cal,offset)]
    initial=[linear_table(1<<i)for i in range(5)]+[ONES,0];v=list(initial)
    for aa,bb,op in witness:v.append(v[aa]^v[bb]if op==0 else v[aa]&v[bb]if op==1 else v[aa]|v[bb])
    assert all(t in v for t in cal)
    lk=linear_ref([MASK if K>>i&1 else 0 for i in range(25)])
    rows=[]
    for m in range(1,32):
        im=inverse(m)
        if im is None:continue
        for y in range(5):
            pm=sum(bool(lk[x+5*y])<<x for x in range(5));qm=K>>(5*y)&31
            r=solve(targets(m,im,pm,qm),a.trials,20261101+32*m+y)
            rows.append(dict(mask=m,inverse=im,row=y,input_mask=pm,output_mask=qm,**r))
        print('PRODUCT_BASIS_CELL',m,'chi_cost',sum(r['best']['cost']for r in rows[-5:]),flush=True)
        a.out.write_text(json.dumps(dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                                       scope='all15circulant row representations; enumerated product signatures, sampled bases/polarities only; no optimality',
                                       calibration_witness_gates=11,rows=rows),indent=2)+'\n')
    print(f'PRODUCT_BASIS_PASS masks=15 rows=75 trials_each={a.trials} truth_each=32 calibration=11')


if __name__=='__main__':main()
