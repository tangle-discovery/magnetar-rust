#!/usr/bin/env python3
"""Whole-permutation graph pilot, seeded from the checked sparse circuit.

Each local rewrite is certified on a cut of depth2 with independent symbolic
word leaves, so polynomial degree does not explode across24 rounds. Allocation
still emits/scorers real RV64I. This pilot is a graph diagnostic until a new
whole executable passes source, QEMU, FIPS and native proof controls.
"""
import argparse,ast,hashlib,importlib.util,json,pathlib,random,resource,time
D=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('global_bool',D/'sparse-rotated.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);js=m.js
def clone_into(g,seed,inputs,rc=None):
    memo=dict(enumerate(inputs))
    def ev(n):
        if n in memo:return memo[n]
        t=seed['nodes'][n];op=t[0]
        deps=t[1:3] if op in ('xor','and','or') else () if op in ('input','zero') else (t[1],)
        args=[ev(a) for a in deps]
        v=g.op(op,args[0],rc if op=='rc' and rc is not None else t[2]) if op in ('rol','rc') else g.op(op,*args)
        memo[n]=v;return v
    roots=[ev(n) for n in seed['roots']]
    return roots,[memo[n] for n in seed['schedule']]
def build():
    g=js.Graph();sparse=json.loads((D/'sparse-seed.json').read_text())['best'];b=json.loads((D/'graph-seed.json').read_text())['best'];roots,seq=clone_into(g,sparse,list(range(25)))
    tree=ast.parse((D/'check-joint.py').read_text());rc=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='RC' for t in n.targets))
    for rnd in range(1,23):
        roots,order=clone_into(g,b,roots,rc[rnd]);seq.extend(order)
    tail,rt=js.build(rc=rc[23],linear=False);order=js.order(tail,rt,mode=1)
    roots,order=clone_into(g,{'nodes':tail.nodes,'roots':rt,'schedule':order},roots);seq.extend(order)
    live=g.reachable(roots);seen=set();seq=[n for n in seq if n in live and n not in seen and not seen.add(n)]
    return g,roots,seq
def local_certificate(g,n,v):
    sub=js.Graph();leaves={};memo={}
    def ev(k,depth):
        if depth==0 or g.nodes[k][0] in ('input','rc'):
            if k not in leaves:leaves[k]=len(leaves)
            return leaves[k]
        key=k,depth
        if key in memo:return memo[key]
        t=g.nodes[k];args=[ev(a,depth-1) for a in g.deps(k)]
        r=sub.op(t[0],args[0],t[2]) if t[0]=='rol' else sub.op(t[0],*args)
        memo[key]=r;return r
    root=ev(n,2);after,rt=js.rewrite(sub,[root],root,v)
    assert js.polynomial(sub,[root])==js.polynomial(after,rt)
def valid(sc):
    # The allocator uses single base-I load/store immediates. Arms needing
    # larger offsets are explicitly excluded, rather than under-counted.
    for ins in sc['code']:
        if ins.startswith(('ld ','sd ')):
            off=int(ins.replace(',',' ').split()[2].split('(')[0])
            if not -2048<=off<2048:return False
    return True
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--iterations',type=int,default=128);ap.add_argument('--out',type=pathlib.Path,default=D/'global-search.json');a=ap.parse_args();start=time.monotonic();rng=random.Random(0x24137)
    g,r,seq=build();seed=js.allocate(g,r,seq);assert valid(seed);best=(g,r,seed);current=best;rows=[]
    def save(done=False):
        g,r,b=best;u=resource.getrusage(resource.RUSAGE_SELF)
        x={'scope':'Whole24roundgraph pilot with exact local Boolean/rotation rewrite certificates and actual31registeremittercost. Only offsets encodable as onebase-Ild/sd allowed. Native full executable discriminator remains required for any gain. Upperbounds only.','done':done,'baseline_instructions':seed['instructions'],'best':{**b,'nodes':g.nodes,'roots':r},'cells':len(rows),'rows':rows,'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'wall_seconds':time.monotonic()-start,'cpu_user_seconds':u.ru_utime,'cpu_system_seconds':u.ru_stime,'peak_rss_kib':u.ru_maxrss,'universal_feasibility':'UNKNOWN'}
        a.out.write_text(json.dumps(x,indent=2)+'\n')
    save();print(f'GLOBAL_SOURCE_CALIBRATION instructions={seed["instructions"]} base_ops={seed["base_ops"]} spills={seed["spill_stores"]}',flush=True)
    for t in range(a.iterations):
        g,r,_=current;n,v=rng.choice(list(js.rewrites(g,r)));local_certificate(g,n,v);ng,nr=js.rewrite(g,r,n,v)
        sc=js.score(ng,nr,rng,3);ok=valid(sc);row={'instructions':sc['instructions'],'base_ops':sc['base_ops'],'stores':sc['spill_stores'],'reloads':sc['reloads'],'valid_immediates':ok,'rewrite_node':n,'rewrite_kind':v};rows.append(row)
        if ok and sc['instructions']<best[2]['instructions']:best=(ng,nr,sc);save();print(f'GLOBAL_BEST cell={t+1} instructions={sc["instructions"]}',flush=True)
        if ok and (sc['instructions']<=current[2]['instructions'] or rng.random()<0.02):current=(ng,nr,sc)
        if t%8==7:save();print(f'GLOBAL_PROGRESS cells={t+1} best={best[2]["instructions"]}',flush=True)
        if t%32==31:current=best
    save(True);print(f'GLOBAL_GRAPH_PASS cells={len(rows)} best={best[2]["instructions"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
