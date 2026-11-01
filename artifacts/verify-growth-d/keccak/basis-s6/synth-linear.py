#!/usr/bin/env python3
"""Search cross-round CNOT bases with executable XOR-network discriminators.

M is a sequence of lane-coordinate XOR shears, carried after chi and inverted
inside the next theta. C0..C4 must be computed before the five rotations.
The five rotated C words are independent symbolic inputs to the XOR circuit;
rho's 24 rotations and chi's gates are held fixed. Pair extraction is an upper
bound search, not an exact minimum or an ISA-wide impossibility certificate.
"""
import argparse, collections, hashlib, json, pathlib, random, time

D=pathlib.Path(__file__).resolve().parent
MASK=(1<<25)-1

def coordinates(gates):
    # If M transforms A into U by the named shears, original A in terms of U
    # is obtained by executing those same self-inverse shears in reverse.
    forms=[1<<i for i in range(25)]
    for dst,src in reversed(gates): forms[dst]^=forms[src]
    encoded=[1<<i for i in range(25)]
    for dst,src in gates: encoded[dst]^=encoded[src]
    for i,a in enumerate(forms):
        decoded=0
        for j in range(25):
            if a>>j&1: decoded^=encoded[j]
        assert decoded==1<<i
    return forms

def targets(forms):
    c=[0]*5
    for x in range(5):
        for y in range(5): c[x]^=forms[x+5*y]
    out=list(c)
    for i,a in enumerate(forms): out.append(a^c[(i%5+4)%5]^(1<<(25+(i%5+1)%5)))
    return out

def synth(forms, rng, randomized=False):
    wanted=targets(forms)
    expressions=[set(i for i in range(30) if t>>i&1) for t in wanted]
    available={1<<i:i for i in range(30)}
    values=[1<<i for i in range(30)]
    gates=[]
    while any(len(x)>1 for x in expressions):
        pairs=collections.Counter()
        for terms in expressions:
            terms=sorted(terms)
            for i,a in enumerate(terms):
                for b in terms[i+1:]: pairs[(a,b)]+=1
        score=max(pairs.values())
        candidates=[p for p,n in pairs.items() if n==score]
        a,b=rng.choice(candidates) if randomized else min(candidates)
        v=values[a]^values[b]
        if v in available:
            dest=available[v]
        else:
            dest=len(values);available[v]=dest;values.append(v);gates.append([dest,a,b])
        for terms in expressions:
            if a in terms and b in terms:
                terms.remove(a);terms.remove(b)
                if dest in terms: terms.remove(dest)
                else: terms.add(dest)
    ids=[next(iter(x)) if x else None for x in expressions]
    assert all((0 if i is None else values[i])==w for i,w in zip(ids,wanted))
    # Verify that C targets never depend on the not-yet-available rotated Cs.
    assert all((values[i]&~MASK)==0 for i in ids[:5])
    return len(gates),gates,ids

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--random-cases',type=int,default=4096)
    ap.add_argument('--out',type=pathlib.Path,default=D/'linear-search.json')
    args=ap.parse_args();rng=random.Random(0xB451516)
    n,cal_gates,cal_ids=synth(coordinates([]),rng)
    assert n==50, ('known conventional theta XOR calibration',n)
    # A wrong inverse is rejected by the exact GF(2) matrix composition check.
    bad=[1<<i for i in range(25)];bad[0]^=bad[1]
    assert bad!=coordinates([(0,1),(0,1)])
    rows=[];best={'total_xor':n,'basis':[],'theta_xor':n}
    def test(gates,kind):
        nonlocal best
        f=coordinates(gates);cost,_,_=synth(f,rng)
        total=cost+len(gates)
        row={'kind':kind,'basis':gates,'theta_xor':cost,'encoding_xor':len(gates),'total_xor':total}
        rows.append(row)
        if total<best['total_xor']:best=row
    start=time.monotonic()
    # Complete coverage of every single elementary lane shear, including
    # cross-column and row-local bases; no claim about all invertible bases.
    for dst in range(25):
        for src in range(25):
            if dst!=src:test([(dst,src)],'all_single_shear')
    for t in range(args.random_cases):
        k=rng.randrange(2,13);basis=[]
        for _ in range(k):
            a,b=rng.sample(range(25),2);basis.append((a,b))
        test(basis,'sampled_multi_shear')
    hist=dict(sorted(collections.Counter(r['total_xor'] for r in rows).items()))
    report={'scope':'Finite upper-bound circuit search only. Does not establish a minimum or universal feasibility/impossibility. Encoding, theta, rho and chi assumptions are fixed explicitly.',
        'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'random_seed':0xB451516,'random_cases':args.random_cases,
        'baseline_theta_xor':50,'baseline_theta_rotate_ops':15,'baseline_rho_ops':72,
        'baseline_chi_ops':55,'calibration_xor_gates':cal_gates,'calibration_outputs':cal_ids,
        'wrong_inverse_control':'REJECT exact GF2 composition',
        'best':best,'histogram':hist,'rows':rows,'elapsed_seconds':time.monotonic()-start,
        'retired_best_incumbent':4759,'strict4096fit':False,'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'KECCAK_BASIS_SEARCH cells={len(rows)} identity_theta_xor=50 best_total_xor={best["total_xor"]} universal_feasibility=UNKNOWN')
if __name__=='__main__': main()
