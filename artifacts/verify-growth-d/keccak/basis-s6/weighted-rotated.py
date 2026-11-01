#!/usr/bin/env python3
"""Cost-aware successor to the frequency-only rotated-basis search.

Pair extraction scores the actual change in XOR gates and distinct rotated
word references. It tests child-aligned and occurrence-aligned orientations.
The same exact polynomial vectors verify the resulting circuit. This improves
the search instrument; it is not an ISA instruction lower-bound calculation.
"""
import argparse,collections,hashlib,importlib.util,json,pathlib,random,time
D=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('rotated',D/'rotated-basis.py')
lib=importlib.util.module_from_spec(spec);spec.loader.exec_module(lib)

def synth(targets,rng,randomized=False):
    expr=[set(t) for t in targets];nodes=[];trace=[]
    while any(len(e)>1 for e in expr):
        occurrences=collections.defaultdict(list)
        for ei,e in enumerate(expr):
            terms=sorted(e)
            for ai,a in enumerate(terms):
                for b in terms[ai+1:]:
                    k,r=lib.key(a,b);occurrences[k].append((ei,a,b,r))
        refs=collections.Counter(t for n in nodes for t in n if t[1])
        refs.update(t for e in expr for t in e if t[1])
        best=None;new=len(nodes)+25
        for (a,b,delta),all_uses in occurrences.items():
            uses=[];used=set()
            for ei,u,v,r in all_uses:
                if (ei,u) in used or (ei,v) in used:continue
                used.add((ei,u));used.add((ei,v));uses.append((ei,u,v,r))
            orientations={0,(-delta)%64}|{r for _,_,_,r in uses}
            for q in orientations:
                diffs=collections.Counter()
                for ei,u,v,r in uses:
                    if u[1]:diffs[u]-=1
                    if v[1]:diffs[v]-=1
                    w=(new,(r-q)%64)
                    if w[1]:diffs[w]+=1
                deps=((a,q),(b,(delta+q)%64))
                for t in deps:
                    if t[1]:diffs[t]+=1
                rotation_delta=sum(int(refs[t]+d>0)-int(refs[t]>0) for t,d in diffs.items())
                assert all(refs[t]+d>=0 for t,d in diffs.items())
                change=1-len(uses)+3*rotation_delta
                rank=(change,rng.random() if randomized else 0,delta!=0,q!=0,a,b,delta,q)
                if best is None or rank<best[0]:best=(rank,deps,uses,q)
        rank,deps,uses,q=best;nodes.append(deps)
        for ei,u,v,r in uses:
            assert u in expr[ei] and v in expr[ei]
            expr[ei].remove(u);expr[ei].remove(v);w=(new,(r-q)%64)
            if w in expr[ei]:expr[ei].remove(w)
            else:expr[ei].add(w)
        trace.append({'gate':new,'delta_ops':rank[0],'occurrences':len(uses),'orientation':q})
    outputs=[next(iter(e)) for e in expr]
    assert all(lib.expand(t,nodes)==w for t,w in zip(outputs,targets))
    return lib.cost(nodes,outputs),nodes,outputs,trace

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--cases',type=int,default=64)
    ap.add_argument('--out',type=pathlib.Path,default=D/'weighted-search.json');args=ap.parse_args()
    rng=random.Random(0x715C0);start=time.monotonic()
    known_net,known_out=lib.known_network();assert lib.cost(known_net,known_out)==137
    n,net,outs,trace=synth(lib.wanted(),rng)
    print(f'WEIGHTED_IDENTITY known137 measured={n}',flush=True)
    best={'total':137,'basis':None,'linear':137,'gates':known_net,'outputs':known_out}
    rows=[{'basis':None,'linear':n,'total':n,'encoder':0,'gates':net,'outputs':outs,'trace':trace}]
    if n<137:best=rows[0]
    old=json.loads((D/'rotated-search.json').read_text())
    candidates=[];seen=set()
    for r in sorted(old['rows'],key=lambda r:r['total']):
        k=tuple(r['basis'])
        if k not in seen:candidates.append(k);seen.add(k)
        if len(candidates)>=args.cases:break
    for i,j,k in candidates:
        cost,net,outs,trace=synth(lib.wanted(i,j,k),rng)
        encoder=1+3*bool(k);row={'basis':[i,j,k],'linear':cost,'encoder':encoder,'total':cost+encoder}
        rows.append(row)
        if row['total']<best['total']:
            best={**row,'gates':net,'outputs':outs,'trace':trace}
        if len(rows)%8==0:print(f'WEIGHTED_PROGRESS cells={len(rows)} best={best["total"]}',flush=True)
    report={'scope':'Weighted greedy rotation-aware basis search; exact polynomial circuit verification, upper bounds only; native register/spill costs excluded.',
        'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'known_control_ops':137,'weighted_identity_ops':n,'best':best,'rows':rows,
        'cells':len(rows),'elapsed_seconds':time.monotonic()-start,'random_seed':0x715C0,
        'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'KECCAK_WEIGHTED_SEARCH cells={len(rows)} identity={n} best_total={best["total"]} universal_feasibility=UNKNOWN',flush=True)
if __name__=='__main__':main()
