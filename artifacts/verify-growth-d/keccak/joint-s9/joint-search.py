#!/usr/bin/env python3
"""Seeded chi/iota/theta/rho DAG search with an emitting RV64I allocator.

All scores count actual emitted base instructions, including rotation scratch,
stores and reloads. Search space and finite outcomes are upper bounds only.
The incumbent137 linear graph is always an arm; no greedy resynthesis replaces
it. Nonlinear-coordinate alternatives and local rotated-XOR rewrites are
checked against exact Boolean word polynomials, independently of allocation.
"""
import argparse, collections, hashlib, importlib.util, itertools, json
import pathlib, random, resource, time
D=pathlib.Path(__file__).resolve().parent
def module(name,p):
    s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
rot=module('rotated_s6',D.parent/'basis-s6/rotated-basis.py')
joint=module('joint_s6',D.parent/'basis-s6/joint-boundary.py')
COMP=joint.COMP;BM=joint.M;MASK=(1<<64)-1

class Graph:
    def __init__(self):
        self.nodes=[('input',i) for i in range(25)];self.cache={x:i for i,x in enumerate(self.nodes)}
    def op(self,op,*args):
        if op in ('xor','and','or'):
            a,b=sorted(args)
            if a==b:
                if op=='xor':return self.op('zero')
                return a
            if self.nodes[a][0]=='zero':return b if op!='and' else a
            if self.nodes[b][0]=='zero':return a if op!='and' else b
            args=(a,b)
        if op=='not' and self.nodes[args[0]][0]=='not':return self.nodes[args[0]][1]
        if op=='rol':
            a,k=args;k%=64
            if k==0:return a
            if self.nodes[a][0]=='rol':
                _,v,r=self.nodes[a];return self.op('rol',v,(r+k)%64)
            args=(a,k)
        node=(op,*args)
        if node not in self.cache:self.cache[node]=len(self.nodes);self.nodes.append(node)
        return self.cache[node]
    def xor(self,*args):
        if not args:return self.op('zero')
        v=args[0]
        for w in args[1:]:v=self.op('xor',v,w)
        return v
    def deps(self,n):
        x=self.nodes[n]
        if x[0] in ('input','zero'):return ()
        return x[1:3] if x[0] in ('xor','and','or') else (x[1],)
    def reachable(self,roots):
        seen=set()
        def walk(n):
            if n in seen:return
            seen.add(n)
            for a in self.deps(n):walk(a)
        for a in roots:walk(a)
        return seen
    def cost(self,roots):
        return sum(0 if self.nodes[n][0] in ('input','zero') else 3 if self.nodes[n][0]=='rol' else rc_cost(self.nodes[n][2]) if self.nodes[n][0]=='rc' else 1 for n in self.reachable(roots))

def rc_cost(rc):
    base=rc&~255;low=rc&255
    if rc<2048:return 1
    if base==1<<31:low^=1
    return 2+bool(low)

def chi_forms():
    """Enumerate exact five-bit row domains, then minimize shared negations."""
    rows=[]
    for y in range(5):
        options=[]
        for x in range(5):
            i=5*y+x;p=5*y+(x+1)%5;q=5*y+(x+2)%5
            opts=[]
            for op,np,nq,no in itertools.product(('and','or'),range(2),range(2),range(2)):
                good=True
                for z in range(32):
                    bits=z<<(5*y);a=(bits>>i&1)^no;b=(bits>>p&1)^np;c=(bits>>q&1)^nq
                    got=a^((b&c) if op=='and' else (b|c))
                    original=[((bits>>k)&1)^int(k in BM) for k in range(5*y,5*y+5)]
                    want=original[x]^((original[(x+1)%5]^1)&original[(x+2)%5])^int(i in COMP)
                    if got!=want:good=False;break
                if good:opts.append((op,np,nq,no))
            assert opts
            options.append(opts)
        def negs(fs):
            return {5*y+(x+d)%5 for x,f in enumerate(fs) for d,b in ((0,f[3]),(1,f[1]),(2,f[2])) if b}
        best=min(itertools.product(*options),key=lambda fs:(len(negs(fs)),fs))
        rows.extend(best)
    assert sum(len({5*y+(x+d)%5 for x in range(5) for d,b in ((0,rows[5*y+x][3]),(1,rows[5*y+x][1]),(2,rows[5*y+x][2])) if b}) for y in range(5))==5
    return rows
FORMS=chi_forms()

def build(changes=(),rc=1,linear=True):
    g=Graph();quad=[]
    for i,(op,np,nq,no) in enumerate(FORMS):
        y,x=divmod(i,5);p=5*y+(x+1)%5;q=5*y+(x+2)%5
        quad.append(g.op(op,g.op('not',p) if np else p,g.op('not',q) if nq else q))
    chi=[];fs={f['i']:f for f in changes}
    for i,(_,np,nq,no) in enumerate(FORMS):
        if i not in fs:
            chi.append(g.xor(g.op('not',i) if no else i,quad[i]));continue
        f=fs[i];common=f['common'];outer=[k for k in range(25) if f['factor']>>k&1]
        a=g.op('not',common) if f['pneg'] else common
        b=g.xor(*outer);b=g.op('not',b) if f['qneg'] else b
        h=g.op(f['op'],a,b)
        js=f['j'];terms=[i,h,quad[js]]+[k for k in range(25) if f['residual']>>k&1]
        chi.append(g.xor(*terms))
        if FORMS[js][3]:chi[-1]=g.op('not',chi[-1])
    assert g.cost(chi)==55 if not changes else True
    chi[0]=g.op('rc',chi[0],rc)
    if not linear:return g,chi
    # Lift the *explicit*137-operation seed without any heuristic synthesis.
    net,outs=rot.known_network();values=list(chi)
    def term(t):return g.op('rol',values[t[0]],t[1])
    for a,b in net:values.append(g.xor(term(a),term(b)))
    roots=[term(t) for t in outs]
    return g,roots

def polynomial(g,roots):
    """ANF for output bit0; a rotation shifts every input bit index mod64.

    RC is a formal *word* variable, so this check applies to every RC as well
    as all1600 state bits. Boolean variables are idempotent in products.
    """
    memo={}
    def xor(a,b):return a^b
    def times(a,b):
        r=set()
        for u in a:
            for v in b:
                t=tuple(sorted(set(u)|set(v)))
                if t in r:r.remove(t)
                else:r.add(t)
        return r
    def ev(n):
        if n in memo:return memo[n]
        node=g.nodes[n];op=node[0]
        if op=='input':r={((node[1],0),)}
        elif op=='zero':r=set()
        elif op=='not':r=ev(node[1])^{()}
        elif op=='rol':r={tuple(sorted((v,(k+node[2])%64) for v,k in t)) for t in ev(node[1])}
        elif op=='rc':r=ev(node[1])^{((25,0),)}
        else:
            a,b=map(ev,node[1:]);r=xor(a,b) if op=='xor' else times(a,b) if op=='and' else xor(xor(a,b),times(a,b))
        memo[n]=r;return r
    return [ev(n) for n in roots]

def order(g,roots,rng=None,mode=0):
    live=g.reachable(roots);pending={n:len(g.deps(n)) for n in live if g.nodes[n][0] not in ('input','zero')}
    children=collections.defaultdict(list);uses=collections.Counter(roots)
    for n in pending:
        for a in g.deps(n):children[a].append(n);uses[a]+=1
    available=set(n for n in live if g.nodes[n][0] in ('input','zero'))
    for a in available:
        for n in children[a]:pending[n]-=1
    ready={n for n,c in pending.items() if c==0};out=[]
    # A seed order consumes each finished D immediately. An alternate
    # release-first order and perturbed priorities explore live-range cost.
    noises={n:rng.random() for n in pending} if rng else {}
    while ready:
        def rank(n):
            deps=g.deps(n);kill=sum(uses[a]==1 for a in deps)
            if mode==0:return (n,)
            if mode==1:return (-kill,n)
            return (-kill+noises[n]*2,n)
        n=min(ready,key=rank);ready.remove(n);out.append(n)
        for a in g.deps(n):uses[a]-=1
        for m in children[n]:
            pending[m]-=1
            if pending[m]==0:ready.add(m)
    assert len(out)==len(pending)
    return out

BASES={1<<63:1032,1<<31:1040,(1<<63)|(1<<31):1048,(1<<63)|0x8000:1056,(1<<31)|0x8000:1064,(1<<63)|(1<<31)|0x8000:1072}
def allocate(g,roots,schedule,locations=None):
    """Linear-scan allocator with next-use eviction; every score has code.

    Register0 is never allocated. Memory slots are initially undefined and a
    store precedes any reload. Outputs remain live through the boundary.
    """
    loc=dict(enumerate([f'x{i+1}' for i in range(25)])) if locations is None else dict(enumerate(locations))
    owner={r:n for n,r in loc.items()};free={f'x{i}' for i in range(1,32)}-set(owner)
    uses=collections.defaultdict(collections.deque)
    for step,n in enumerate(schedule):
        for a in g.deps(n):uses[a].append(step)
    for a in roots:uses[a].append(len(schedule))
    code=[];stored=set();slots={};peak=len(owner);spills=reloads=0
    def slot(n):
        if n not in slots:slots[n]=1104+8*len(slots)
        return slots[n]
    def drop(n):
        if n in loc:
            r=loc.pop(n);owner.pop(r);free.add(r)
    def getreg(protected):
        nonlocal spills
        if not free:
            choices=[n for n in loc if n not in protected]
            assert choices,'no eviction candidate'
            n=max(choices,key=lambda n:((uses[n][0] if uses[n] else 10**9),n))
            if uses[n] and n not in stored:
                code.append(f'sd {loc[n]}, {slot(n)}(x0)');stored.add(n);spills+=1
            drop(n)
        r=min(free,key=lambda s:int(s[1:]));free.remove(r);return r
    def load(n,protected):
        nonlocal reloads
        if g.nodes[n][0]=='zero':return 'x0'
        if n not in loc:
            assert n in stored
            r=getreg(protected);code.append(f'ld {r}, {slot(n)}(x0)');loc[n]=r;owner[r]=n;reloads+=1
        return loc[n]
    for n in list(loc):
        if not uses[n]:drop(n)
    for step,n in enumerate(schedule):
        node=g.nodes[n];op=node[0];deps=g.deps(n);protected=set(deps)
        rs=[load(a,protected) for a in deps]
        for a in deps:assert uses[a].popleft()==step
        dead=[a for a in deps if not uses[a] and a in loc]
        if dead:
            dst=loc[dead[0]];drop(dead[0]);free.remove(dst)
        else:dst=getreg(protected)
        # For rotations and RC loads, reserve an additional physical register.
        scratch=None
        if op=='rol' or (op=='rc' and node[2]>=2048):scratch=getreg(protected)
        peak=max(peak,len(owner)+1+bool(scratch))
        if op in ('xor','and','or'):code.append(f'{op} {dst}, {rs[0]}, {rs[1]}')
        elif op=='not':code.append(f'xori {dst}, {rs[0]}, -1')
        elif op=='rol':
            k=node[2];code.extend([f'srli {scratch}, {rs[0]}, {64-k}',f'slli {dst}, {rs[0]}, {k}',f'or {dst}, {dst}, {scratch}'])
        elif op=='rc':
            rc=node[2]
            if rc<2048:code.append(f'xori {dst}, {rs[0]}, {rc}')
            else:
                base=rc&~255;low=rc&255
                if base==1<<31:low^=1
                code.append(f'lui {scratch}, 8' if base==0x8000 else f'ld {scratch}, {BASES[base]}(x0)')
                code.append(f'xor {dst}, {rs[0]}, {scratch}')
                if low:code.append(f'xori {dst}, {dst}, {low}')
        else:raise AssertionError(node)
        if scratch:free.add(scratch)
        for a in dead[1:]:drop(a)
        loc[n]=dst;owner[dst]=n
    output=[]
    for n in roots:output.append(load(n,set(roots)))
    assert len(set(output))==25
    return {'instructions':len(code),'base_ops':g.cost(roots),'spill_stores':spills,'reloads':reloads,'peak_registers':peak,'schedule':schedule,'code':code,'outputs':output}

def rewrite(g,roots,n,variant):
    """Algebra-preserving local XOR/rotation equality; rebuild reachable DAG."""
    out=Graph();memo={i:i for i in range(25)}
    def ev(k):
        if k in memo:return memo[k]
        node=g.nodes[k];op=node[0];args=[ev(a) for a in g.deps(k)]
        if k==n:
            if op=='xor':
                a,b=node[1:]
                if variant<4:
                    u,v=(a,b) if variant<2 else (b,a)
                    assert g.nodes[u][0]=='xor'
                    x,y=g.nodes[u][1:]
                    if variant%2:x,y=y,x
                    r=out.xor(ev(x),out.xor(ev(y),ev(v)))
                elif variant==4:
                    assert g.nodes[a][0]==g.nodes[b][0]=='rol' and g.nodes[a][2]==g.nodes[b][2]
                    r=out.op('rol',out.xor(ev(g.nodes[a][1]),ev(g.nodes[b][1])),g.nodes[a][2])
                else:
                    u,v=(a,b) if g.nodes[a][0]=='not' else (b,a)
                    r=out.op('not',out.xor(ev(g.nodes[u][1]),ev(v)))
            else:
                assert op=='rol' and g.nodes[node[1]][0]=='xor'
                a,b=g.nodes[node[1]][1:];r=out.xor(out.op('rol',ev(a),node[2]),out.op('rol',ev(b),node[2]))
        elif op in ('rol','rc'):r=out.op(op,args[0],node[2])
        else:r=out.op(op,*args)
        memo[k]=r;return r
    return out,[ev(n) for n in roots]

def rewrites(g,roots):
    for n in sorted(g.reachable(roots)):
        node=g.nodes[n]
        if node[0]=='xor':
            a,b=node[1:]
            if g.nodes[a][0]=='xor':yield n,0;yield n,1
            if g.nodes[b][0]=='xor':yield n,2;yield n,3
            if g.nodes[a][0]==g.nodes[b][0]=='rol' and g.nodes[a][2]==g.nodes[b][2]:yield n,4
            if g.nodes[a][0]=='not' or g.nodes[b][0]=='not':yield n,5
        elif node[0]=='rol' and g.nodes[node[1]][0]=='xor':yield n,6

def score(g,roots,rng,trials):
    best=None
    for t in range(trials):
        s=order(g,roots,rng,mode=min(t,2));a=allocate(g,roots,s)
        if best is None or (a['instructions'],a['spill_stores'],a['reloads'])<(best['instructions'],best['spill_stores'],best['reloads']):best=a
    return best

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--iterations',type=int,default=2000);ap.add_argument('--trials',type=int,default=4);ap.add_argument('--seed',type=int,default=0x137519);ap.add_argument('--out',type=pathlib.Path,default=D/'search.json');args=ap.parse_args()
    start=time.monotonic();rng=random.Random(args.seed);g,roots=build();target=polynomial(g,roots)
    net,outs=rot.known_network();assert rot.cost(net,outs)==137
    baseline=score(g,roots,rng,args.trials)
    best=(g,roots,baseline);current=best;rows=[]
    choices=[]
    for i,step,op,p,q in itertools.product(range(25),(-1,1),('and','or'),range(2),range(2)):
        f=joint.factor(i,step,op,p,q)
        if f is not None:choices.append(f)
    def record(arm,graph,rt,sc,changes=None):
        row={k:sc[k] for k in ('instructions','base_ops','spill_stores','reloads','peak_registers')};row.update(arm=arm,iteration=len(rows),changes=changes)
        rows.append(row)
    record('explicit137_seed',g,roots,baseline)
    print('JOINT137_CALIBRATION '+json.dumps(rows[-1]),flush=True)
    # Every distinct single nonlinear coordinate is tested, then multiple
    # coordinates and local graph/schedule moves compete in the same search.
    for t in range(args.iterations):
        changes=None
        if t<len(choices):
            changes=[choices[t]];ng,nr=build(changes);arm='nonlinear_single'
        elif t%7==0:
            changes=[]
            for y in rng.sample(range(5),rng.randrange(2,6)):
                changes.append(rng.choice([f for f in choices if f['i']//5==y]))
            ng,nr=build(changes);arm='nonlinear_multi'
        else:
            bg,br,_=current;options=list(rewrites(bg,br));n,v=rng.choice(options)
            ng,nr=rewrite(bg,br,n,v);arm='rotated_xor_rewrite'
        if polynomial(ng,nr)!=target:raise AssertionError(('source-equivalence',arm,changes))
        sc=score(ng,nr,rng,args.trials);record(arm,ng,nr,sc,changes)
        if sc['instructions']<best[2]['instructions']:
            best=(ng,nr,sc);print('JOINT137_BEST '+json.dumps(rows[-1]),flush=True)
        old=current[2]['instructions'];temp=1+(t%150)/75
        if sc['instructions']<=old or rng.random()<0.06*2**((old-sc['instructions'])/temp):current=(ng,nr,sc)
        if t%150==149:current=best
        if t%100==99:print(f'JOINT137_PROGRESS cells={len(rows)} best={best[2]["instructions"]}',flush=True)
    bg,br,bs=best;u=resource.getrusage(resource.RUSAGE_SELF)
    report={'scope':'Finite seeded joint nonlinear-coordinate/rotated-linear DAG search; actual emitted RV64I spill cost, upper bounds only. Single boundary uses formal RC word in source polynomial check. No universal lower bound.','script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'seed':args.seed,'trials':args.trials,'cells':len(rows),'calibration137':'PASS xor50 rotations29','baseline':baseline,'best':{**bs,'nodes':bg.nodes,'roots':br},'rows':rows,'wall_seconds':time.monotonic()-start,'cpu_user_seconds':u.ru_utime,'cpu_system_seconds':u.ru_stime,'peak_rss_kib':u.ru_maxrss,'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'KECCAK_JOINT137_PASS cells={len(rows)} baseline={baseline["instructions"]} best={bs["instructions"]} universal_feasibility=UNKNOWN',flush=True)
if __name__=='__main__':main()
