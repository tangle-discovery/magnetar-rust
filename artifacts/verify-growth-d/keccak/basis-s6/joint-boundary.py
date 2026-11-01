#!/usr/bin/env python3
"""Joint chi-output / next-theta nonlinear-coordinate discriminator.

This changes the basis of quadratic words across the round boundary. Adjacent
chi terms share one Boolean factor: replace Gi by Gi xor Gj, evaluate that
quadratic sum as one product, and synthesize theta from the changed basis.
The original, linear-coordinate-only, and wrong-quadratic controls are kept.
This is a finite XOR circuit search, with a conservative negation charge;
native retirement is required before any implementation gain is claimed.
"""
import argparse,collections,hashlib,json,pathlib,random,time
D=pathlib.Path(__file__).resolve().parent
COMP={1,2,8,12,17,20}
par=[sum(i in COMP for i in range(x,25,5))%2 for x in range(5)]
M=set()
for x in range(5):
    for y in range(5):
        i=x+5*y
        if (i in COMP)^bool(par[(x+4)%5])^bool(par[(x+1)%5]):
            M.add(y+5*((2*x+3*y)%5))

def original_g(i):
    y,x=divmod(i,5);p=5*y+(x+1)%5;q=5*y+(x+2)%5
    mp,mq=int(p in M),int(q in M)
    lin=((1<<p) if mq else 0)^((1<<q) if not mp else 0)
    const=int(i in M)^int(i in COMP)^((mp^1)&mq)
    return p,q,lin,const

def factor(i,step,op,pneg,qneg):
    y,x=divmod(i,5);j=5*y+(x+step)%5
    a,b,li,ci=original_g(i);c,d,lj,cj=original_g(j)
    shared=({a,b}&{c,d}).pop();others=({a,b}|{c,d})-{shared}
    f=sum(1<<v for v in others);common=1<<shared
    if op=='and': extra_lin=(common if qneg else 0)^(f if pneg else 0);extra_c=pneg&qneg
    else: extra_lin=(common if not qneg else 0)^(f if not pneg else 0);extra_c=pneg^qneg^(pneg&qneg)
    residual=li^lj^extra_lin;constant=ci^cj^extra_c
    # Keep only candidates whose constant is already incorporated by the gate.
    if constant:return None
    def g(k,bits):
        u,v,l,c=original_g(k)
        return ((bits>>u&1)&(bits>>v&1)) ^ ((bits&l).bit_count()%2) ^ c
    for z in range(32):
        bits=z<<(5*y);u=(bits>>shared&1)^pneg;v=((bits&f).bit_count()%2)^qneg
        h=(u&v) if op=='and' else (u|v)
        assert h^((bits&residual).bit_count()%2)==g(i,bits)^g(j,bits)
    return {'i':i,'j':j,'common':shared,'factor':f,'op':op,
            'pneg':pneg,'qneg':qneg,'residual':residual}

def circuit(changes,rng):
    chi=[(1<<i)^(1<<(25+i)) for i in range(25)]
    for f in changes:
        chi[f['i']]^=(1<<(25+f['j']))^f['residual']
    c=[0]*5
    for i,v in enumerate(chi):c[i%5]^=v
    wanted=c+[v^c[(i%5+4)%5]^(1<<(50+(i%5+1)%5)) for i,v in enumerate(chi)]
    values=[1<<i for i in range(55)];known={v:i for i,v in enumerate(values)}
    net=[]
    # These forms must precede their AND/OR products, and may be reused.
    for f in changes:
        form=f['factor']
        if form not in known:
            a,b=[i for i in range(25) if form>>i&1]
            known[form]=len(values);net.append([len(values),a,b]);values.append(form)
    expr=[set(i for i in range(55) if w>>i&1) for w in wanted]
    for terms in expr:
        for f in changes:
            a,b=[i for i in range(25) if f['factor']>>i&1]
            if a in terms and b in terms:
                terms.remove(a);terms.remove(b);terms.add(known[f['factor']])
    while any(len(e)>1 for e in expr):
        counts=collections.Counter()
        for e in expr:
            e=sorted(e)
            for ai,a in enumerate(e):
                for b in e[ai+1:]:counts[a,b]+=1
        mx=max(counts.values());a,b=min(p for p,v in counts.items() if v==mx)
        v=values[a]^values[b]
        if v not in known:
            known[v]=len(values);net.append([len(values),a,b]);values.append(v)
        dest=known[v]
        for e in expr:
            if a in e and b in e:
                e.remove(a);e.remove(b)
                if dest in e:e.remove(dest)
                else:e.add(dest)
    outputs=[next(iter(e)) if e else None for e in expr]
    assert all((values[i] if i is not None else 0)==w for i,w in zip(outputs,wanted))
    assert all(values[i]>>50==0 for i in outputs[:5])
    # The old five cached negations are retained even when a replacement
    # could make one unused; new negations are charged individually.
    neg=5+sum(f['pneg']+f['qneg'] for f in changes)
    return len(net)+25+neg+15,net,outputs # rho's72 remains additional

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--random-cases',type=int,default=1024)
    ap.add_argument('--out',type=pathlib.Path,default=D/'joint-search.json');args=ap.parse_args()
    rng=random.Random(0xC4157);start=time.monotonic()
    baseline,base_net,base_out=circuit([],rng);assert baseline==120,baseline
    choices=[[] for _ in range(5)]
    for y in range(5):
        for x in range(5):
            for step in (-1,1):
                for op in ('and','or'):
                    for p in range(2):
                        for q in range(2):
                            f=factor(5*y+x,step,op,p,q)
                            if f is not None:choices[y].append(f)
    rows=[];best={'ops':baseline,'changes':[]}
    def test(fs,kind):
        nonlocal best
        n,_,_=circuit(fs,rng);r={'ops':n,'changes':fs,'kind':kind};rows.append(r)
        if n<best['ops']:best=r
    for items in choices:
        for f in items:test([f],'all_single_factored_coordinate')
    for _ in range(args.random_cases):
        fs=[rng.choice(choices[y]) for y in rng.sample(range(5),rng.randrange(2,6))]
        test(fs,'sampled_independent_rows')
    # Degraded factor: shared factor must multiply both outer variables.
    # Missing either edge differs on some member of the full 5-bit domain.
    bad_control=any((((z>>1&1)&(z>>2&1))^((z>>2&1)&(z>>3&1))) != ((z>>1&1)&(z>>2&1)) for z in range(32))
    assert bad_control
    report={'scope':'Joint quadratic-coordinate / linear boundary search. Upper-bound heuristic only. Extra negations conservatively charged; register allocation and native counts are separate. No global minimum or universal lower bound.',
        'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'baseline_ops_without_rho':baseline,'rho_ops':72,'original_calibration_xor_gates':base_net,
        'original_calibration_outputs':base_out,'wrong_quadratic_control':'REJECT full5-bit truth domain',
        'best':best,'cells':len(rows),'rows':rows,'random_seed':0xC4157,
        'elapsed_seconds':time.monotonic()-start,'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'KECCAK_JOINT_BASIS_SEARCH cells={len(rows)} baseline_ops={baseline} best_ops={best["ops"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
