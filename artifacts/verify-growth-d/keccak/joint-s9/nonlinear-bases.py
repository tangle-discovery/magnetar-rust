#!/usr/bin/env python3
"""Joint full row-quadratic bases, explicit137 linear seed, actual live cost.

Earlier arms changed at most one quadratic coordinate per row. This tests
all invertible5-element subsets of the ten single/adjacent-pair quadratic
forms, one row at a time, then samples simultaneous multi-row bases. Every
candidate is checked exactly and scored by the emitting31-register allocator.
"""
import argparse,collections,hashlib,importlib.util,itertools,json,pathlib,random,resource,time
D=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('nonlinear_js',D/'joint-search.py');js=importlib.util.module_from_spec(s);s.loader.exec_module(js)
FORMS=[1<<i for i in range(5)]+[(1<<i)|(1<<((i+1)%5)) for i in range(5)]
def inverse(rows):
    a=[v|(1<<(5+i)) for i,v in enumerate(rows)]
    for col in range(5):
        pivot=next((i for i in range(col,5) if a[i]>>col&1),None)
        if pivot is None:return None
        a[col],a[pivot]=a[pivot],a[col]
        for i in range(5):
            if i!=col and a[i]>>col&1:a[i]^=a[col]
    assert [v&31 for v in a]==[1<<i for i in range(5)]
    inv=[v>>5 for v in a]
    for i in range(5):
        v=0
        for j in range(5):
            if inv[i]>>j&1:v^=rows[j]
        assert v==1<<i
    return inv
BASES=[tuple(c) for c in itertools.combinations(FORMS,5) if inverse(c) is not None]
IDENTITY=tuple(1<<i for i in range(5))
def build(bases,rng,randomized=False):
    g=js.Graph();original_xor=g.xor;linear_forms={i:frozenset([i]) for i in range(25)};known={v:i for i,v in linear_forms.items()}
    def form(n):
        if n not in linear_forms:
            t=g.nodes[n]
            linear_forms[n]=form(t[1])^form(t[2]) if t[0]=='xor' else frozenset() if t[0]=='zero' else frozenset([n])
        return linear_forms[n]
    def sxor(*args):
        if not args:return g.op('zero')
        v=args[0]
        for w in args[1:]:
            f=form(v)^form(w)
            if f in known:v=known[f]
            else:v=original_xor(v,w);known[f]=v;linear_forms[v]=f
        return v
    g.xor=sxor
    quad=[]
    for i,(op,np,nq,no) in enumerate(js.FORMS):
        y,x=divmod(i,5);p=5*y+(x+1)%5;q=5*y+(x+2)%5
        quad.append(g.op(op,g.op('not',p) if np else p,g.op('not',q) if nq else q))
    chi=[]
    for y,basis in enumerate(bases):
        inv=inverse(basis);assert inv is not None;hs=[]
        for bits in basis:
            xs=[i for i in range(5) if bits>>i&1]
            if len(xs)==1:
                i=5*y+xs[0];hs.append((quad[i],0,js.FORMS[i][3]));continue
            k=next(k for k in range(5) if bits==(1<<k)|(1<<((k+1)%5)))
            opts=[]
            for op,p,q in itertools.product(('and','or'),range(2),range(2)):
                f=js.joint.factor(5*y+k,1,op,p,q)
                if f is not None:opts.append(f)
            assert opts
            f=rng.choice(opts) if randomized else min(opts,key=lambda f:(f['residual'].bit_count()+f['pneg']+f['qneg'],f['op'],f['pneg'],f['qneg']))
            a=f['common'];a=g.op('not',a) if f['pneg'] else a
            b=g.xor(*(i for i in range(25) if f['factor']>>i&1));b=g.op('not',b) if f['qneg'] else b
            hs.append((g.op(f['op'],a,b),f['residual'],0))
        for x in range(5):
            terms=[5*y+x];residual=0;constant=0
            for j in range(5):
                if inv[x]>>j&1:
                    h,r,c=hs[j];terms.append(h);residual^=r;constant^=c
            terms.extend(i for i in range(25) if residual>>i&1)
            # Identity uses the same complemented-input form as the known
            # seed, preserving its137+55+1 calibration exactly.
            if constant and len(terms)==2:v=g.xor(g.op('not',terms[0]),terms[1])
            else:
                v=g.xor(*terms)
                if constant:v=g.op('not',v)
            chi.append(v)
    chi[0]=g.op('rc',chi[0],1);values=list(chi);net,out=js.rot.known_network()
    def term(t):return g.op('rol',values[t[0]],t[1])
    for a,b in net:values.append(g.xor(term(a),term(b)))
    return g,[term(t) for t in out]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--random-cases',type=int,default=2500);ap.add_argument('--out',type=pathlib.Path,default=D/'nonlinear-bases.json');a=ap.parse_args();start=time.monotonic();rng=random.Random(0xB4515137)
    g,r=build([IDENTITY]*5,rng);target=js.polynomial(g,r);old,rt=js.build();assert target==js.polynomial(old,rt) and g.cost(r)==193
    base=js.score(g,r,rng,7)
    known=json.loads((D/'graph-seed.json').read_text())['best'];kg=js.Graph();kg.nodes=[tuple(n) for n in known['nodes']];kg.cache={n:i for i,n in enumerate(kg.nodes)}
    assert js.polynomial(kg,known['roots'])==target
    control=js.allocate(kg,known['roots'],known['schedule']);assert control['instructions']==193
    best=(kg,known['roots'],control);rows=[]
    print(f'FULL_NONLINEAR_CALIBRATION bases={len(BASES)} linear=137 boundary_base_ops=193 allocated={base["instructions"]} known_control={control["instructions"]}',flush=True)
    arms=[]
    for y in range(5):
        for basis in BASES:
            fs=[IDENTITY]*5;fs[y]=basis;arms.append((fs,False,'complete_single_row_basis'))
    for _ in range(a.random_cases):arms.append(([rng.choice(BASES) for y in range(5)],True,'sampled_joint_rows'))
    for fs,randomized,kind in arms:
        ng,nr=build(fs,rng,randomized);assert js.polynomial(ng,nr)==target,'wronginverse/quadraticcoordinate'
        sc=js.score(ng,nr,rng,5);row={k:sc[k] for k in ('instructions','base_ops','spill_stores','reloads','peak_registers')};row.update(bases=fs,kind=kind);rows.append(row)
        if sc['instructions']<best[2]['instructions']:best=(ng,nr,sc);print('FULL_NONLINEAR_BEST '+json.dumps(row),flush=True)
        if len(rows)%200==0:print(f'FULL_NONLINEAR_PROGRESS cells={len(rows)} best={best[2]["instructions"]}',flush=True)
    g,r,b=best;u=resource.getrusage(resource.RUSAGE_SELF);report={'scope':'Completeinvertiblesubsetsoftenrowquadraticformsone-rowatatime plus sampledjointrows, seededexplicit137linear circuit, exact1600bitpolynomialchecks andactual31registerspillcost. Notallnonlinearcoordinates, notallprograms, upperboundsonly.','script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'bases_per_row':len(BASES),'seed':0xB4515137,'baseline':base,'known193_control':control,'best':{**b,'nodes':g.nodes,'roots':r},'cells':len(rows),'rows':rows,'wall_seconds':time.monotonic()-start,'cpu_user_seconds':u.ru_utime,'cpu_system_seconds':u.ru_stime,'peak_rss_kib':u.ru_maxrss,'universal_feasibility':'UNKNOWN'}
    a.out.write_text(json.dumps(report,indent=2)+'\n');print(f'FULL_NONLINEAR_PASS cells={len(rows)} best={b["instructions"]} universal_feasibility=UNKNOWN')
if __name__=='__main__':main()
