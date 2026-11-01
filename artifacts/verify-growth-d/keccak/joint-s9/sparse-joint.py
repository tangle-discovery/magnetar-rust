#!/usr/bin/env python3
"""Joint graph search across the mandatory sparse input and first boundary.

The same explicit137 linear circuit seeds both linear layers. Only the21
mandated zero words are specialized. All four runtime words remain symbolic.
Score the *whole* first boundary, including live registers and real spills.
"""
import argparse,hashlib,json,pathlib,random,resource,time
import importlib.util
D=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('js_sparse',D/'joint-search.py');js=importlib.util.module_from_spec(s);s.loader.exec_module(js)
def sparse():
    g=js.Graph();z=g.op('zero');values=list(range(4))+[z]*21
    def term(t):return g.op('rol',values[t[0]],t[1])
    net,out=js.rot.known_network()
    for a,b in net:values.append(g.xor(term(a),term(b)))
    b=[term(t) for t in out];b=[g.op('not',v) if i in js.BM else v for i,v in enumerate(b)]
    tail,roots=js.build();memo=dict(enumerate(b))
    def ev(n):
        if n in memo:return memo[n]
        node=tail.nodes[n];args=[ev(a) for a in tail.deps(n)]
        if node[0] in ('rol','rc'):v=g.op(node[0],args[0],node[2])
        else:v=g.op(node[0],*args)
        memo[n]=v;return v
    return g,[ev(n) for n in roots]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--iterations',type=int,default=4000);ap.add_argument('--out',type=pathlib.Path,default=D/'sparse-search.json');args=ap.parse_args();rng=random.Random(0x204137);start=time.monotonic()
    g,roots=sparse();target=js.polynomial(g,roots);base=js.score(g,roots,rng,8);best=(g,roots,base);current=best;rows=[]
    print('SPARSE_JOINT_BASE '+json.dumps({k:base[k] for k in ('instructions','base_ops','spill_stores','reloads')}),flush=True)
    for t in range(args.iterations):
        g,roots,_=current;n,v=rng.choice(list(js.rewrites(g,roots)));ng,nr=js.rewrite(g,roots,n,v)
        assert js.polynomial(ng,nr)==target
        sc=js.score(ng,nr,rng,5);rows.append({k:sc[k] for k in ('instructions','base_ops','spill_stores','reloads','peak_registers')})
        if sc['instructions']<best[2]['instructions']:
            best=(ng,nr,sc);print(f'SPARSE_JOINT_BEST cell={t+1} instructions={sc["instructions"]}',flush=True)
        old=current[2]['instructions']
        if sc['instructions']<=old or rng.random()<0.07*2**((old-sc['instructions'])/2):current=(ng,nr,sc)
        if t%200==199:current=best
    g,roots,b=best;u=resource.getrusage(resource.RUSAGE_SELF)
    report={'scope':'Finite sparse-runtime-input plus first chi/theta/rho graph search, allfour64-bit runtime words symbolic,21 mandatoryzero lanes only. Actual emitted RV64I spill cost. No feasibility/lower-bound inference.','script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'joint_script_sha256':hashlib.sha256((D/'joint-search.py').read_bytes()).hexdigest(),'iterations':args.iterations,'seed':0x204137,'baseline':base,'best':{**b,'nodes':g.nodes,'roots':roots},'rows':rows,'wall_seconds':time.monotonic()-start,'cpu_user_seconds':u.ru_utime,'cpu_system_seconds':u.ru_stime,'peak_rss_kib':u.ru_maxrss,'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n');print(f'SPARSE_JOINT_PASS cells={len(rows)} best={b["instructions"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
