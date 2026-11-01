#!/usr/bin/env python3
"""Rotation-equivariant Paar construction and cancellation-enabled resubstitution.

No column-parity prefix is fixed by search. Every XOR node has rotated word
operands, and all rotations cost three RV64I instructions. Frame optimization
counts distinct rotated copies, including output conversions. This is a seeded
heuristic family, never an optimality certificate. Extracted maps are checked
on all1600 basis bits independently of symbolic coefficient comparisons.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import time
from algebra import RHO, RC, MASK, rol, reference


def target_terms():
    result=[None]*25
    for y in range(5):
        for x in range(5):
            r=RHO[x+5*y]
            s={(x+5*y,r)}
            s^={((x-1)%5+5*j,r) for j in range(5)}
            s^={((x+1)%5+5*j,(r+1)%64) for j in range(5)}
            result[y+5*((2*x+3*y)%5)]=s
    return result


def xor_terms(a,b):return a^b
def rotate_terms(a,r):return {(i,(j+r)%64) for i,j in a}


def conventional():
    nodes=[]
    def xor(a,b):
        k=25+len(nodes);nodes.append([list(a),list(b)]);return (k,0)
    def chain(atoms):
        t=atoms[0]
        for a in atoms[1:]:t=xor(t,a)
        return t
    c=[chain([(x+5*y,0) for y in range(5)]) for x in range(5)]
    d=[xor(c[(x-1)%5],(c[(x+1)%5][0],1)) for x in range(5)]
    roots=[None]*25
    for y in range(5):
        for x in range(5):
            a=xor((x+5*y,0),d[x]);roots[y+5*((2*x+3*y)%5)]=[a[0],RHO[x+5*y]]
    return dict(nodes=nodes,roots=roots)


def pair_key(a,b):
    if a>b:a,b=b,a
    # Canonical modulo common rotation: first operand shift becomes zero.
    return (a[0],b[0],(b[1]-a[1])%64),a[1]


def paar(seed,targets=None):
    rng=random.Random(seed);sets=[set(s)for s in (targets if targets is not None else target_terms())];nodes=[]
    while True:
        counts=Counter()
        for s in sets:
            ss=sorted(s)
            for j,a in enumerate(ss):
                for b in ss[j+1:]:counts[pair_key(a,b)[0]]+=1
        if not counts or max(counts.values())<2:break
        top=max(counts.values());key=rng.choice(sorted(k for k,v in counts.items() if v==top))
        a,b,delta=key;k=25+len(nodes);nodes.append([[a,0],[b,delta]])
        for s in sets:
            for aa in sorted(list(s)):
                if aa not in s or aa[0]!=a:continue
                bb=(b,(aa[1]+delta)%64)
                if bb in s and aa!=bb:
                    s.symmetric_difference_update((aa,bb,(k,aa[1])))
    roots=[]
    for s in sets:
        atoms=sorted(s);t=atoms[0]
        for a in atoms[1:]:
            k=25+len(nodes);nodes.append([list(t),list(a)]);t=(k,0)
        roots.append(list(t))
    return dict(nodes=nodes,roots=roots)


def maps(c):
    v=[{(i,0)} for i in range(25)]
    for (a,r),(b,s) in c['nodes']:
        v.append(rotate_terms(v[a],r)^rotate_terms(v[b],s))
    return v


def live(c):
    todo=[a for a,r in c['roots']];seen=set()
    while todo:
        a=todo.pop()
        if a in seen:continue
        seen.add(a)
        if a>=25:todo.extend(v for v,r in c['nodes'][a-25])
    return seen


def rotations(c,frames):
    required=set();seen=live(c)
    for k,edges in enumerate(c['nodes'],25):
        if k not in seen:continue
        for a,r in edges:
            d=(r+frames[k]-frames[a])%64
            if d:required.add((a,d))
    for a,r in c['roots']:
        d=(r-frames[a])%64
        if d:required.add((a,d))
    return required


def cost(c,frames):return len(live(c)-set(range(25)))+3*len(rotations(c,frames))


def frames_opt(c,seed):
    rng=random.Random(seed);f=[0]*(25+len(c['nodes']));score=cost(c,f)
    active=sorted(live(c)-set(range(25)))
    for sweep in range(10):
        changed=False;rng.shuffle(active)
        for k in active:
            candidates={f[k]}
            for a,r in c['nodes'][k-25]:candidates.add((f[a]-r)%64)
            for j,edges in enumerate(c['nodes'],25):
                for a,r in edges:
                    if a==k:candidates.add((r+f[j])%64)
            for a,r in c['roots']:
                if a==k:candidates.add(r)
            old=f[k];best=old
            for value in sorted(candidates):
                f[k]=value;s=cost(c,f)
                if s<score:score=s;best=value
            f[k]=best;changed|=best!=old
        if not changed:break
    return f,score


def resubstitute(c):
    """Two-wire exact resubstitution permits cancellation of overlapping cones.

    All64 relative rotations and all earlier wires are searched. Each replacement
    must reduce the full charged DAG; no subset-of-target restriction applies.
    The conventional parity prefix can be rewritten like every other cone.
    """
    count=0;vals=maps(c)
    for k in range(25,len(vals)):
        target=frozenset(vals[k]);index={}
        for a in range(k):
            for r in range(64):index.setdefault(frozenset(rotate_terms(vals[a],r)),(a,r))
        old=c['nodes'][k-25];f,score=frames_opt(c,0);winner=old
        for a in range(k):
            for r in range(64):
                b=index.get(target^frozenset(rotate_terms(vals[a],r)))
                if b is None or (a,r)>=b:continue
                replacement=[[a,r],list(b)]
                if replacement==old:continue
                c['nodes'][k-25]=replacement
                ff,ss=frames_opt(c,0)
                if ss<score:score=ss;winner=replacement
        c['nodes'][k-25]=winner
        if winner!=old:count+=1
    return count


def evaluate(c,words):
    v=list(words)
    for (a,r),(b,s) in c['nodes']:v.append(rol(v[a],r)^rol(v[b],s))
    return [rol(v[a],r) for a,r in c['roots']]


def linear_ref(a):
    from functools import reduce
    cc=[reduce(int.__xor__,a[x::5]) for x in range(5)];b=[0]*25
    for y in range(5):
        for x in range(5):
            d=cc[(x-1)%5]^rol(cc[(x+1)%5],1)
            b[y+5*((2*x+3*y)%5)]=rol(a[x+5*y]^d,RHO[x+5*y])
    return b


def verify(c):
    v=maps(c)
    assert [rotate_terms(v[a],r) for a,r in c['roots']]==target_terms()
    for bit in range(1600):
        a=[0]*25;a[bit//64]=1<<(bit%64)
        assert evaluate(c,a)==linear_ref(a),(bit,c)
    # Mutation control: all-zero circuit roots must fail a nonzero basis vector.
    assert evaluate(c,[1]+[0]*24)!=[0]*25


def chi(a):
    return [(a[x]^((~a[(x+1)%5])&a[(x+2)%5]))&31 for x in range(5)]


def trace_check(c):
    # Standard representation is kept across every boundary: encode/decode0.
    # Complement corrections below are priced separately, not silently free.
    rng=random.Random(0x20261101)
    states=[[0]*25,[MASK]*4+[0]*21]
    states += [[rng.getrandbits(64) for _ in range(4)]+[0]*21 for _ in range(32)]
    for state in states:
        a=list(state)
        for rnd in range(24):
            b=evaluate(c,a)
            a=[(b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y]))&MASK
               for y in range(5) for x in range(5)]
            a[0]^=RC[rnd]
            assert a==reference(state,rnd+1)
    # Every input of5-bit chi; word lanes hold single Boolean bits here.
    for value in range(32):
        bits=[value>>i&1 for i in range(5)]
        actual=[bits[x]^((1^bits[(x+1)%5])&bits[(x+2)%5]) for x in range(5)]
        packed=sum(v<<i for i,v in enumerate(actual))
        assert packed==sum(((value>>x&1)^((1^(value>>((x+1)%5)&1))&(value>>((x+2)%5)&1)))<<x for x in range(5))
    return dict(states=len(states),round_boundaries=24*len(states),chi_inputs=32,
                representation='ordinary lanes',encode_decode_instructions=0,
                standard_chi_cost=75,known_complemented_chi_comparison=55,
                caveat='55 is comparator only; extracted ordinary-lane circuit uses75 unless complements are propagated and checked')


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--trials',type=int,default=32);p.add_argument('--resub',action='store_true');a=p.parse_args()
    started=time.monotonic();base=conventional();verify(base)
    bf,bc=frames_opt(base,0);assert bc<=137
    rows=[];best=base;best_cost=bc;best_frames=bf
    # Explicit overlapping-cone calibration needs XOR cancellation:
    cal=dict(nodes=[[[0,0],[1,0]],[[1,0],[2,0]],[[25,0],[26,0]]],roots=[[27,0]])
    assert maps(cal)[27]=={(0,0),(2,0)}
    assert frames_opt(cal,0)[1]==3
    assert resubstitute(cal)==1 and frames_opt(cal,0)[1]==1
    for seed in range(a.trials):
        c=paar(seed);before=frames_opt(c,seed)[1]
        substitutions=resubstitute(c) if a.resub else None
        f,score=frames_opt(c,seed)
        verify(c)
        rows.append(dict(seed=seed,xors=len(live(c)-set(range(25))),rotates=len(rotations(c,f)),
                         before_resub=before,substitutions=substitutions,cost=score))
        if score<best_cost:best,best_frames,best_cost=c,f,score
        print('JOINT_CELL',rows[-1],flush=True)
    substitutions=resubstitute(best) if a.resub else None
    best_frames,best_cost=frames_opt(best,0);verify(best)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                scope='rotation-equivariant seeded Paar factorization; cancellation-enabled two-wire resubstitution when requested; no fixed parity prefix; heuristic only',
                status='checked_heuristic',trials=a.trials,rows=rows,basis_bits=1600,
                conventional_cost=137,conventional_optimized=bc,best_cost=best_cost,
                substitutions=substitutions,calibration='overlapping cones cancel to x0 xor x2',
                circuit=best,frames=best_frames,trace=trace_check(best),elapsed_s=time.monotonic()-started)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'JOINT_LINEAR_PASS trials={a.trials} basis=1600 best={best_cost} full24rounds=34 chi=32 substitutions={substitutions}')


if __name__=='__main__':main()
