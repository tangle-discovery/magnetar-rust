#!/usr/bin/env python3
"""Seed the sparse joint search with actual retained source, not the worse298.

Recover atomic rotations from the checked round0 source, append the scored
spill-free boundary, and verify the same exact polynomial as the broader
sparse construction. Progress snapshots are recoverable while search runs.
"""
import argparse,hashlib,importlib.util,json,pathlib,random,resource,time
D=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('rot_bool',D/'sparse-rotated.py');rb=importlib.util.module_from_spec(s);s.loader.exec_module(rb)
js=rb.js
def calibrated():
    text=(D.parent/'basis-s6/incumbent-main.rs').read_text();text=text[text.index('_start:')+7:text.index('"#);')]
    code=[x.strip() for x in text.splitlines() if x.strip()][:122]
    start=[i for i,x in enumerate(code) if x=='ecall'][3]+1
    g=js.Graph();z=g.op('zero');regs={f'x{i}':z for i in range(32)}
    for i in range(4):regs[f'x{10+i}']=i
    i=start
    while i<len(code):
        p=code[i].replace(',',' ').split();op=p[0]
        if op=='srli':
            q=code[i+1].replace(',',' ').split();r=code[i+2].replace(',',' ').split()
            assert q[0]=='slli' and r==['or',q[1],q[1],p[1]] and p[2]==q[2] and int(p[3])+int(q[3])==64
            regs[q[1]]=g.op('rol',regs[p[2]],int(q[3]));i+=3;continue
        if op=='xor':regs[p[1]]=g.xor(regs[p[2]],regs[p[3]])
        elif op=='xori':assert int(p[3])==-1;regs[p[1]]=g.op('not',regs[p[2]])
        elif op=='mv':regs[p[1]]=regs[p[2]]
        else:raise AssertionError(code[i])
        i+=1
    meta=json.loads((D/'candidate-main.json').read_text());b=[regs[r] for r in meta['first_locations']]
    baseline=json.loads((D/'search-frozen.json').read_text())['best']
    tail=js.Graph();tail.nodes=[tuple(n) for n in baseline['nodes']];tail.cache={n:i for i,n in enumerate(tail.nodes)};memo=dict(enumerate(b))
    def ev(n):
        if n in memo:return memo[n]
        t=tail.nodes[n];args=[ev(a) for a in tail.deps(n)]
        v=g.op(t[0],args[0],t[2]) if t[0] in ('rol','rc') else g.op(t[0],*args)
        memo[n]=v;return v
    return g,[ev(n) for n in baseline['roots']]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--iterations',type=int,default=12000);ap.add_argument('--out',type=pathlib.Path,default=D/'sparse-calibrated-search.json');a=ap.parse_args();rng=random.Random(0x289137);start=time.monotonic()
    g,roots=calibrated();target=js.polynomial(g,roots)
    weak,wr=rb.m.sparse();assert js.polynomial(weak,wr)==target,'source equivalence to existing sparse model'
    base=js.score(g,roots,rng,12);best=(g,roots,base);current=best;rows=[]
    def save(done=False):
        g,r,b=best;u=resource.getrusage(resource.RUSAGE_SELF)
        report={'scope':'Finite actual-source calibrated sparse joint nonlinear/rotated graph search. Every runtime seed quantified by exact polynomial equality. Actual emitted31-register allocator cost. Upper bounds only; no lower-bound claim.','done':done,'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'joint_script_sha256':hashlib.sha256((D/'joint-search.py').read_bytes()).hexdigest(),'wrapper_sha256':hashlib.sha256((D/'sparse-rotated.py').read_bytes()).hexdigest(),'baseline':base,'best':{**b,'nodes':g.nodes,'roots':r},'cells':len(rows),'seed':0x289137,'rows':rows,'wall_seconds':time.monotonic()-start,'cpu_user_seconds':u.ru_utime,'cpu_system_seconds':u.ru_stime,'peak_rss_kib':u.ru_maxrss,'universal_feasibility':'UNKNOWN'}
        a.out.write_text(json.dumps(report,indent=2)+'\n')
    save();print(f'SPARSE_SOURCE_CALIBRATION weak298 actual={base["instructions"]} base_ops={base["base_ops"]}',flush=True)
    for t in range(a.iterations):
        g,r,_=current;n,v=rng.choice(list(js.rewrites(g,r)));ng,nr=js.rewrite(g,r,n,v);assert js.polynomial(ng,nr)==target
        sc=js.score(ng,nr,rng,6);rows.append({k:sc[k] for k in ('instructions','base_ops','spill_stores','reloads','peak_registers')})
        if sc['instructions']<best[2]['instructions']:
            best=(ng,nr,sc);save();print(f'SPARSE_SOURCE_BEST cell={t+1} instructions={sc["instructions"]}',flush=True)
        old=current[2]['instructions']
        if sc['instructions']<=old or rng.random()<0.06*2**((old-sc['instructions'])/2):current=(ng,nr,sc)
        if t%250==249:current=best;save();print(f'SPARSE_SOURCE_PROGRESS cells={t+1} best={best[2]["instructions"]}',flush=True)
    save(True);print(f'SPARSE_SOURCE_PASS cells={len(rows)} best={best[2]["instructions"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
