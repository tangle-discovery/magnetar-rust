#!/usr/bin/env python3
"""Rotation-aware linear-basis circuit search, verified over GF(2)[z]/(z^64-1).

Search U_i=A_i xor rol(A_j,k), synthesize the entire theta/rho/pi linear
map from U, and charge the encoder. Common XOR pairs are shared modulo
a global word rotation. Exact 1600-bit polynomial vectors verify every
output and gate; this is an upper-bound heuristic, not an exact minimum.
No source or native improvement is inferred from a modeled circuit alone.
"""
import argparse,collections,hashlib,json,pathlib,random,time
D=pathlib.Path(__file__).resolve().parent
R=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]

def xor(*args):
    out=set()
    for a in args:out.symmetric_difference_update(a)
    return out
def rot(a,k):return {(n,(r+k)%64) for n,r in a}
def wanted(i=None,j=None,k=0):
    a=[{(n,0)} for n in range(25)]
    if i is not None:a[i]=xor(a[i],rot(a[j],k))
    c=[xor(*(a[x+5*y] for y in range(5))) for x in range(5)]
    d=[xor(c[(x+4)%5],rot(c[(x+1)%5],1)) for x in range(5)]
    out=[None]*25
    for y in range(5):
        for x in range(5):
            out[y+5*((2*x+3*y)%5)]=rot(xor(a[x+5*y],d[x]),R[x][y])
    return out
def key(a,b):
    if a>b:a,b=b,a
    return (a[0],b[0],(b[1]-a[1])%64),a[1]
def expand(term,nodes):
    n,r=term
    if n<25:return {(n,r)}
    a,b=nodes[n-25]
    return xor(rot(expand(a,nodes),r),rot(expand(b,nodes),r))
def cost(nodes,outputs):
    shifted=set()
    for a,b in nodes:
        if a[1]:shifted.add(a)
        if b[1]:shifted.add(b)
    for t in outputs:
        if t[1]:shifted.add(t)
    return len(nodes)+3*len(shifted)
def known_network():
    nodes=[]
    def add(a,b):
        n=len(nodes)+25;nodes.append((a,b));return (n,0)
    c=[]
    for x in range(5):
        v=(x,0)
        for y in range(1,5):v=add(v,(x+5*y,0))
        c.append(v)
    d=[add(c[(x+4)%5],(c[(x+1)%5][0],1)) for x in range(5)]
    out=[None]*25
    for y in range(5):
        for x in range(5):
            v=add((x+5*y,0),d[x])
            out[y+5*((2*x+3*y)%5)]=(v[0],R[x][y])
    assert all(expand(t,nodes)==w for t,w in zip(out,wanted()))
    assert cost(nodes,out)==137
    return nodes,out
def synth(targets,rng,randomized=False):
    expr=[set(v) for v in targets];nodes=[]
    while any(len(e)>1 for e in expr):
        choices=collections.Counter()
        for e in expr:
            e=sorted(e)
            for ai,a in enumerate(e):
                for b in e[ai+1:]:choices[key(a,b)[0]]+=1
        mx=max(choices.values());ties=[p for p,n in choices.items() if n==mx]
        # Favor unrotated children among equal-coverage XOR factors.
        if randomized: p=rng.choice(ties)
        else:p=min(ties,key=lambda p:(p[2]!=0,p))
        a,b,delta=p;new=len(nodes)+25;nodes.append(((a,0),(b,delta)))
        for e in expr:
            pairs=[];terms=sorted(e)
            for ai,u in enumerate(terms):
                for v in terms[ai+1:]:
                    kk,anchor=key(u,v)
                    if kk==p:pairs.append((u,v,anchor))
            for u,v,r in pairs:
                if u not in e or v not in e:continue
                e.remove(u);e.remove(v);w=(new,r)
                if w in e:e.remove(w)
                else:e.add(w)
    outputs=[next(iter(e)) for e in expr]
    assert all(expand(t,nodes)==w for t,w in zip(outputs,targets))
    return cost(nodes,outputs),nodes,outputs
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--sample-cases',type=int,default=512)
    ap.add_argument('--out',type=pathlib.Path,default=D/'rotated-search.json');args=ap.parse_args()
    rng=random.Random(0xC2055);start=time.monotonic()
    base,net,outs=synth(wanted(),rng)
    # Known conventional circuit: C=20 XOR, D=5 XOR+5 rotates,
    # outputs=25 XOR+24 rotates. Its137 is a certified upper bound.
    known_net,known_out=known_network();known=cost(known_net,known_out)
    assert wanted(0,5,0)!=wanted(), 'wrong inverse control must differ'
    best={'total':137,'basis':None,'linear':137,'kind':'known_conventional_control'};rows=[]
    def test(i,j,k,randomized=False):
        nonlocal best
        n,g,o=synth(wanted(i,j,k),rng,randomized)
        encoder=1+(3 if k else 0);total=n+encoder
        row={'basis':[i,j,k],'linear':n,'encoder':encoder,'total':total,'randomized_ties':randomized}
        rows.append(row)
        if total<best['total']:
            best=row.copy();best['gates']=g;best['outputs']=o
    # Deterministic complete set of rho-aligned shears, one for each pair.
    for i in range(25):
        for j in range(25):
            if i!=j:test(i,j,(R[j%5][j//5]-R[i%5][i//5])%64)
    for t in range(args.sample_cases):
        i,j=rng.sample(range(25),2);test(i,j,rng.randrange(64),True)
    report={'scope':'Rotation-aware full linear-layer circuit search; greedy upper bounds, no minimum/lower-bound claim. Native register and spill costs excluded; encoder included.',
        'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'known_conventional_ops':137,'heuristic_identity_ops':base,
        'known_conventional_gates':known_net,'known_conventional_outputs':known_out,
        'heuristic_calibration_gap_ops':base-known,
        'identity_gates':net,'identity_outputs':outs,'wrong_inverse_control':'REJECT exact polynomial vector mismatch',
        'best':best,'rows':rows,'cells':len(rows),'random_seed':0xC2055,
        'elapsed_seconds':time.monotonic()-start,'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'KECCAK_ROTATED_BASIS_SEARCH cells={len(rows)} known_linear=137 heuristic_identity={base} best_total={best["total"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
