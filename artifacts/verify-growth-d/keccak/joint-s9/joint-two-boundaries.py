#!/usr/bin/env python3
"""Test cross-boundary Boolean/rotation rewrites from the calibrated winner.

Two consecutive chi/iota/theta/rho boundaries share a single31-register
allocation problem. Their two RC words are distinct formal variables in
the exact polynomial oracle. This is a finite upper-bound discriminator.
"""
import argparse,hashlib,importlib.util,inspect,json,pathlib,random,resource,time
D=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('two_bool',D/'sparse-rotated.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);js=m.js
oracle_source=inspect.getsource(js.polynomial);assert oracle_source.count('((25,0),)')==1
oracle_source=oracle_source.replace('((25,0),)','((25+node[2],0),)')
ctx=vars(js).copy();exec(compile(oracle_source,'distinct-formal-round-constants','exec'),ctx);poly=ctx['polynomial']
def build():
    seed=json.loads((D/'graph-seed.json').read_text())['best'];g=js.Graph();g.nodes=[tuple(n) for n in seed['nodes']];g.cache={n:i for i,n in enumerate(g.nodes)}
    memo=dict(enumerate(seed['roots']))
    def ev(n):
        if n in memo:return memo[n]
        t=seed['nodes'][n];op=t[0]
        deps=t[1:3] if op in ('xor','and','or') else () if op in ('input','zero') else (t[1],)
        args=[ev(a) for a in deps]
        v=g.op(op,args[0],0x8082 if op=='rc' else t[2]) if op in ('rol','rc') else g.op(op,*args)
        memo[n]=v;return v
    roots=[ev(n) for n in seed['roots']];live=g.reachable(roots);seen=set();order=[]
    for n in seed['schedule']+[memo[n] for n in seed['schedule']]:
        if n in live and n not in seen:order.append(n);seen.add(n)
    return g,roots,order
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--iterations',type=int,default=256);ap.add_argument('--out',type=pathlib.Path,default=D/'two-boundaries.json');a=ap.parse_args();start=time.monotonic();rng=random.Random(0x388137)
    g,r,seed_order=build();target=poly(g,r);sc=js.allocate(g,r,seed_order);assert sc['instructions']==388,sc['instructions']
    best=(g,r,sc);current=best;rows=[]
    def save(done=False):
        bg,br,bs=best;u=resource.getrusage(resource.RUSAGE_SELF)
        x={'scope':'Finite two-boundary nonlinear/rotation rewrite pilot; exact all1600bitpolynomials withdistinctformalRCwords, actual31registerallocatorcost, upperboundsonly. No universalboundorfeasibilityclaim.','done':done,'seed_calibration_ops':388,'best':{**bs,'nodes':bg.nodes,'roots':br},'cells':len(rows),'rows':rows,'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'wall_seconds':time.monotonic()-start,'cpu_user_seconds':u.ru_utime,'cpu_system_seconds':u.ru_stime,'peak_rss_kib':u.ru_maxrss,'universal_feasibility':'UNKNOWN'}
        a.out.write_text(json.dumps(x,indent=2)+'\n')
    save();print('TWO_BOUNDARY_CALIBRATION_PASS operations=388 distinct_RC_words=True',flush=True)
    for t in range(a.iterations):
        g,r,_=current;n,v=rng.choice(list(js.rewrites(g,r)));ng,nr=js.rewrite(g,r,n,v);assert poly(ng,nr)==target
        c=js.score(ng,nr,rng,4);rows.append({k:c[k] for k in ('instructions','base_ops','spill_stores','reloads','peak_registers')})
        if c['instructions']<best[2]['instructions']:best=(ng,nr,c);save();print(f'TWO_BOUNDARY_BEST cell={t+1} instructions={c["instructions"]}',flush=True)
        old=current[2]['instructions']
        if c['instructions']<=old or rng.random()<0.05*2**((old-c['instructions'])/2):current=(ng,nr,c)
        if t%16==15:save();print(f'TWO_BOUNDARY_PROGRESS cells={t+1} best={best[2]["instructions"]}',flush=True)
        if t%64==63:current=best
    save(True);print(f'TWO_BOUNDARY_PASS cells={len(rows)} best={best[2]["instructions"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
