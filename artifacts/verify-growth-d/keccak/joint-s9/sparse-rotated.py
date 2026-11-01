#!/usr/bin/env python3
"""Add rotated Boolean equalities to the joint sparse two-layer search.

The original137 seed and exact polynomial oracle are unchanged. Moves push
complements and products through rotations to expose shared work across the
first chi/next-linear boundary. Every candidate has real allocator cost.
"""
import hashlib,json,pathlib,sys
import importlib.util
D=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('sparse_rotated',D/'sparse-joint.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
js=m.js;original_choices=js.rewrites;original_rewrite=js.rewrite
def choices(g,roots):
    yield from original_choices(g,roots)
    for n in sorted(g.reachable(roots)):
        t=g.nodes[n]
        if t[0]=='not' and g.nodes[t[1]][0]=='rol':yield n,7
        if t[0]=='rol' and g.nodes[t[1]][0]=='not':yield n,8
        if t[0]=='rol' and g.nodes[t[1]][0]=='zero':yield n,9
        if t[0]=='not' and g.nodes[t[1]][0]=='xor':yield n,10;yield n,11
        if t[0] in ('and','or'):
            a,b=(g.nodes[a] for a in t[1:])
            if a[0]==b[0]=='not':yield n,12
            if a[0]==b[0]=='rol' and a[2]==b[2]:yield n,13
        if t[0]=='rol' and g.nodes[t[1]][0] in ('and','or'):yield n,14
def rewrite(g,roots,n,v):
    if v<7:return original_rewrite(g,roots,n,v)
    out=js.Graph();memo={i:i for i in range(25)}
    def ev(k):
        if k in memo:return memo[k]
        t=g.nodes[k];op=t[0]
        if k==n:
            u=g.nodes[t[1]]
            if v==7:r=out.op('rol',out.op('not',ev(u[1])),u[2])
            elif v==8:r=out.op('not',out.op('rol',ev(u[1]),t[2]))
            elif v==9:r=out.op('zero')
            elif v in (10,11):
                a,b=u[1:]
                if v==11:a,b=b,a
                r=out.xor(out.op('not',ev(a)),ev(b))
            elif v==12:
                a,b=(g.nodes[a][1] for a in t[1:]);r=out.op('not',out.op('or' if op=='and' else 'and',ev(a),ev(b)))
            elif v==13:
                a,b=(g.nodes[a] for a in t[1:]);r=out.op('rol',out.op(op,ev(a[1]),ev(b[1])),a[2])
            else:
                a,b=u[1:];r=out.op(u[0],out.op('rol',ev(a),t[2]),out.op('rol',ev(b),t[2]))
        else:
            args=[ev(a) for a in g.deps(k)]
            r=out.op(op,args[0],t[2]) if op in ('rol','rc') else out.op(op,*args)
        memo[k]=r;return r
    return out,[ev(n) for n in roots]
js.rewrites=choices;js.rewrite=rewrite
if __name__=='__main__':
    m.main()
    p=pathlib.Path(sys.argv[sys.argv.index('--out')+1]);x=json.loads(p.read_text());x['rotated_boolean_wrapper_sha256']=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest();p.write_text(json.dumps(x,indent=2)+'\n')
