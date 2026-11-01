#!/usr/bin/env python3
"""Exact seven-compression Merkle graph, cut at chaining states.

The clean and dirty arms share the same abstract u32 graph. A dirty u64
holds the exact residue modulo2^32; upper bits are never a state or output.
Only seed-independent expressions may become constants. Known-bit masks
are conservative, including carry uncertainty in modular addition.
"""
from pathlib import Path
from collections import Counter
import hashlib, json, random, re, sys
sys.setrecursionlimit(30000)
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
BASE=(HERE.parent/'wide-word/word_sha.rs').read_text()
K=[int(x,16) for x in re.findall(r'0x[0-9a-f]+',re.search(r'const K: \[u32; 64\] = \[(.*?)\];',BASE,re.S).group(1))]
IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
M=(1<<32)-1
def rr(x,n):return ((x>>n)|(x<<(32-n)))&M
def sig(op,x):
    a,b,c,rot={'big0':(2,13,22,True),'big1':(6,11,25,True),'small0':(7,18,3,False),'small1':(17,19,10,False)}[op]
    return rr(x,a)^rr(x,b)^(rr(x,c) if rot else x>>c)
def add_bits(p,q):
    """Possible carry set; discarding cross-bit correlation only widens it."""
    z=o=0;carry={0}
    for i in range(32):
        def options(r):return [0] if r[0]>>i&1 else ([1] if r[1]>>i&1 else [0,1])
        sums={a+b+c for a in options(p) for b in options(q) for c in carry}
        bits={s&1 for s in sums};carry={s>>1 for s in sums}
        if bits=={0}:z|=1<<i
        if bits=={1}:o|=1<<i
    return z,o

class Graph:
    def __init__(self):self.nodes=[];self.memo={};self.bits=[];self.blocks=[]
    def node(self,op,*args):
        key=(op,*args)
        if key in self.memo:return self.memo[key]
        if op=='const':bits=(M^args[0],args[0])
        elif op=='boundary':bits=self.bits[args[0]]
        elif op in ('input','param'):bits=(0,0)
        elif op=='select':
            p,q=[self.bits[x] for x in args[1:]];bits=(p[0]&q[0],p[1]&q[1])
        elif op in ('add','xor','and'):
            bits=self.bits[args[0]]
            for a in args[1:]:
                p,q=bits,self.bits[a]
                if op=='add':bits=add_bits(p,q)
                elif op=='and':bits=(p[0]|q[0],p[1]&q[1])
                else:bits=((p[0]&q[0])|(p[1]&q[1]),(p[0]&q[1])|(p[1]&q[0]))
        else:
            z,o=self.bits[args[0]];unknown=M^(z|o)
            # Sigma is linear overF2: a bit is known only when every source bit is.
            a,b,c,rot={'big0':(2,13,22,True),'big1':(6,11,25,True),'small0':(7,18,3,False),'small1':(17,19,10,False)}[op]
            u=rr(unknown,a)|rr(unknown,b)|(rr(unknown,c) if rot else unknown>>c)
            value=sig(op,o);bits=((M^u)&(M^value),(M^u)&value)
        if op not in ('const','input','param','boundary') and bits[0]|bits[1]==M:return self.const(bits[1])
        n=len(self.nodes);self.memo[key]=n;self.nodes.append(key);self.bits.append(bits);return n
    def const(self,x):return self.node('const',x&M)
    def comb(self,op,*args):
        flat=[];v=M if op=='and' else 0
        for a in args:
            if self.nodes[a][0]=='const':
                x=self.nodes[a][1]
                v=(v+x)&M if op=='add' else (v^x if op=='xor' else v&x)
            else:flat.append(a)
        if op=='xor':flat=[a for a in sorted(set(flat)) if flat.count(a)&1]
        if op=='and':
            if v==0:return self.const(0)
            flat=sorted(set(flat))
        if not flat:return self.const(v)
        if v!=(M if op=='and' else 0):flat.append(self.const(v))
        if len(flat)==1:return flat[0]
        return self.node(op,*sorted(flat))
    def compress(self,state,block,label):
        w=list(block);C=self.comb;U=self.node
        for t in range(16,64):w.append(C('add',w[t-16],U('small0',w[t-15]),w[t-7],U('small1',w[t-2])))
        a,b,c,d,e,f,g,h=state
        for t in range(64):
            ch=C('xor',g,C('and',e,C('xor',f,g)))
            maj=C('xor',C('and',a,b),C('and',c,C('xor',a,b)))
            t1=C('add',h,U('big1',e),ch,self.const(K[t]),w[t])
            t2=C('add',U('big0',a),maj)
            a,b,c,d,e,f,g,h=C('add',t1,t2),a,b,c,C('add',d,t1),e,f,g
        out=[C('add',s,x) for s,x in zip(state,[a,b,c,d,e,f,g,h])]
        self.blocks.append({'label':label,'state':state,'block':block,'result':out,'schedule':w,'rounds':64,'feed_forward_words':8})
        return out
    def order(self,roots,cut=()):
        order=[];seen=set(cut)
        def visit(i):
            if i in seen:return
            seen.add(i);op,*args=self.nodes[i]
            if op in ('input','param','const','boundary'):return
            for a in args:visit(a)
            order.append(i)
        for i in roots:visit(i)
        return order
    def eval(self,seed):
        out=[]
        for op,*a in self.nodes:
            if op=='const':v=a[0]
            elif op=='input':v=int.from_bytes(seed[4*a[0]:4*a[0]+4],'big')
            elif op=='boundary':v=out[a[0]]
            elif op=='select':v=out[a[1]] if seed[0]>>a[0]&1 else out[a[2]]
            elif op=='add':v=sum(out[i] for i in a)&M
            elif op=='xor':
                v=0
                for i in a:v^=out[i]
            elif op=='and':
                v=M
                for i in a:v&=out[i]
            else:v=sig(op,out[a[0]])
            z,o=self.bits[len(out)]
            if v&z or v&o!=o:raise AssertionError('known-bit unsoundness')
            out.append(v)
        return out

def build():
    g=Graph();seed=[g.node('input',i) for i in range(8)];iv=list(map(g.const,IV));digests=[]
    for j,(word,bits) in enumerate([(0x80000000,256),(0x00800000,264),(0x01800000,264)]):
        result=g.compress(iv,seed+[g.const(word)]+[g.const(0)]*6+[g.const(bits)],f'seed{j}')
        digests.append([g.node('boundary',x) for x in result])
    h=digests[0]
    for level in range(2):
        s=digests[level+1]
        block=[g.node('select',level,x,y) for x,y in zip(s+h,h+s)]
        mid=g.compress(iv,block,f'parent{level}-data')
        mid=[g.node('boundary',x) for x in mid]
        final=g.compress(mid,[g.const(0x80000000)]+[g.const(0)]*14+[g.const(512)],f'parent{level}-padding')
        h=[g.node('boundary',x) for x in final]
    return g,h

def costs(g,order):
    counts=Counter(g.nodes[i][0] for i in order)
    direct=sum((len(g.nodes[i])-2) if g.nodes[i][0] in ('add','and','xor') else 8 for i in order)
    # Independent-per-edge tree relaxation: sharing, register allocation,
    # constants, ABI and memory are excluded, so this is a named graph model.
    dp={};conversion={('D','C'):2,('D','P'):3,('C','D'):0,('C','P'):2,('P','D'):0,('P','C'):1}
    for i,(op,*a) in enumerate(g.nodes):
        if op in ('input','param','const','boundary','select'):
            dp[i]={'D':0,'C':0,'P':2};continue
        if op in ('add','and','xor'):
            price=len(a)-1
            d=price+sum(min(dp[x].values()) for x in a)
            c=price+sum(dp[x]['C'] for x in a) if op!='add' else d+2
            p=price+sum(dp[x]['P'] for x in a) if op!='add' else d+3
        else:
            d=5+dp[a[0]]['P'];c=d+2;p=d+3
        vals={'D':d,'C':c,'P':p}
        dp[i]={r:min(vals[s]+conversion.get((s,r),0) for s in vals) for r in vals}
    return {'node_kinds':dict(counts),'dynamic_nodes':len(order),'direct_dirty_sigma8_core':direct,
            'scope':'graph-specific expression prices, not a general algorithm lower bound; memory/constants/ABI excluded',
            'representations':{'C':'u64 with upper32 zero','P':'u32 duplicated in both halves','D':'u64 exact modulo2^32, upper unconstrained'},
            'rv64i_costs':{'binary_low_word_op':1,'D_to_C':2,'D_to_P':3,'C_to_P':2,'P_to_C':1,'sigma_from_P_to_D':5,'u64_spill_bytes':8,'u32_boundary_bytes':4}}

def mixed_function(g,roots,name,params,cutnames):
    order=g.order(roots,set(cutnames));dynamic=set(order)
    leaves=set(a for i in order for a in g.nodes[i][1:] if a not in dynamic)
    labels={i:('C' if i in leaves else 'D') for i in leaves|dynamic}
    uses={i:set() for i in labels}
    for i in order:
        for a in g.nodes[i][1:]:uses[a].add(i)
    def requirements(i):
        op=g.nodes[i][0]
        if op in ('xor','and'):return labels[i]
        if op=='add':return 'D'
        return 'P'
    def production(i):
        op,*a=g.nodes[i];r=labels[i]
        if op in ('xor','and'):return len(a)-1
        return (len(a)-1 if op=='add' else 5)+({'D':0,'C':2,'P':3}[r])
    def conversions(i):
        need={requirements(j) for j in uses[i]}-{'D',labels[i]}
        if not need:return 0
        if labels[i]=='D':return 4 if need=={'C','P'} else (3 if 'P' in need else 2)
        return 2 if labels[i]=='C' else 1
    def energy():return sum(production(i) for i in order)+sum(conversions(i) for i in labels)
    initial=energy();sweeps=0
    for sweep in range(12):
        changed=0
        for i in order+list(reversed(order)):
            affected={i}|set(g.nodes[i][1:])
            old=labels[i];best=old
            baseline=production(i)+sum(conversions(a) for a in affected);price=baseline
            for r in ('D','C','P'):
                labels[i]=r
                value=production(i)+sum(conversions(a) for a in affected)
                if value<price:best,price=r,value
            labels[i]=best;changed+=best!=old
        sweeps+=1
        if not changed:break
    declarations=[];cached={};defined=set()
    def raw(i):
        if i in cutnames:return '('+cutnames[i]+' as u64)'
        op,*a=g.nodes[i]
        if op=='const':return f'0x{a[0]:08x}u64'
        if op in ('input','param'):return f'(input[{a[0]}] as u64)'
        return f'v{i}'
    def convert(expr,src,dst):
        if src==dst or dst=='D':return expr
        if dst=='P':return ('dup_clean' if src=='C' else 'wide')+'('+expr+')'
        return '('+expr+'>>32)' if src=='P' else '('+expr+'&0xffffffffu64)'
    def get(i,want):
        source=labels[i]
        if want=='D' or source==want:return raw(i)
        key=(i,want)
        if key in cached:return cached[key]
        expr=raw(i)
        # Build both conversions from D through P when both are requested.
        if source=='D' and want=='C' and any(requirements(j)=='P' for j in uses[i]):expr=get(i,'P');source='P'
        label=f'{want.lower()}{i}';declarations.append(f'let {label}:u64={convert(expr,source,want)};\n');cached[key]=label
        return label
    for i in order:
        op,*a=g.nodes[i];want=requirements(i);xs=['('+get(x,want)+')' for x in a]
        if op=='add':expr=xs[0]+''.join('.wrapping_add('+v+')' for v in xs[1:]);produced='D'
        elif op in ('xor','and'):expr=(' ^ ' if op=='xor' else ' & ').join(xs);produced=labels[i]
        else:expr=op+'_dup('+xs[0]+')';produced='D'
        declarations.append(f'let v{i}:u64={convert(expr,produced,labels[i])};\n')
    text=f'#[inline(never)]\nfn {name}({params})->[u32;{len(roots)}] {{\n'+''.join(declarations)
    text+='['+','.join('('+raw(i)+') as u32' for i in roots)+']\n}\n'
    return text,{'name':name,'nodes':len(order),'initial_model':initial,'final_model':energy(),'sweeps':sweeps,'labels':dict(Counter(labels[i] for i in order)),'scope':'Coordinate descent in the declared node-template model; constants/registers/memory/ABI excluded. No optimality or universal lower-bound claim.'}

MIXED=[]
def emit_function(g,roots,name,params,arm,cutnames=None):
    cutnames=cutnames or {};order=g.order(roots,set(cutnames));ty='u64' if arm=='dirty' else 'u32'
    if arm=='mixed':
        text,diagnostic=mixed_function(g,roots,name,params,cutnames);MIXED.append(diagnostic);return text,order
    def n(i):
        if i in cutnames:return cutnames[i]+(' as u64' if arm=='dirty' else '')
        op,*a=g.nodes[i]
        if op=='const':return f'0x{a[0]:08x}{ty}'
        if op in ('input','param'):return f'input[{a[0]}]'+(' as u64' if arm=='dirty' else '')
        return f'v{i}'
    text=f'#[inline(never)]\nfn {name}({params})->[u32;{len(roots)}] {{\n'
    for i in order:
        op,*a=g.nodes[i];xs=['('+n(x)+')' for x in a]
        if op=='add':expr=xs[0]+''.join('.wrapping_add('+v+')' for v in xs[1:])
        elif op in ('xor','and'):expr=(' ^ ' if op=='xor' else ' & ').join(xs)
        else:expr=op+'('+xs[0]+')'
        text+=f'let v{i}:{ty}={expr};\n'
    text+='['+','.join('('+n(i)+') as u32' for i in roots)+']\n}\n'
    return text,order

def emit(arm):
    # Seed shared frontier is preserved, then each complete compression is cut.
    g=Graph();seed=[g.node('input',i) for i in range(8)];iv=list(map(g.const,IV));outs=[]
    for j,(word,bits) in enumerate([(0x80000000,256),(0x00800000,264),(0x01800000,264)]):outs.append(g.compress(iv,seed+[g.const(word)]+[g.const(0)]*6+[g.const(bits)],f'seed{j}'))
    masks={}
    def mark(i,b):
        if masks.get(i,0)&b:return
        masks[i]=masks.get(i,0)|b
        if g.nodes[i][0] not in ('const','input'):
            for a in g.nodes[i][1:]:mark(a,b)
    for j,row in enumerate(outs):
        for i in row:mark(i,1<<j)
    frontier=sorted({a for i,m in masks.items() if m in (1,2,4) and g.nodes[i][0] not in ('const','input') for a in g.nodes[i][1:] if masks[a] not in (1,2,4) and g.nodes[a][0] not in ('const','input')})
    if arm=='clean':helpers=BASE[BASE.index('// A duplicated32-bit input'):BASE.index('macro_rules! round {')]
    else:
        helpers='#[inline(always)] fn wide(x:u64)->u64 {let hi=x<<32;hi|(hi>>32)}\n'
        if arm=='mixed':helpers+='#[inline(always)] fn dup_clean(x:u64)->u64 {x|(x<<32)}\n'
        for op,(a,b,c,rot) in {'big0':(2,13,22,True),'big1':(6,11,25,True),'small0':(7,18,3,False),'small1':(17,19,10,False)}.items():
            helpers+=(f'#[inline(always)] fn {op}_dup(d:u64)->u64 {{(d>>{a})^(d>>{b})^(d>>{c if rot else 32+c})}}\n' if arm=='mixed' else f'#[inline(always)] fn {op}(x:u64)->u64 {{let d=wide(x);(d>>{a})^(d>>{b})^(d>>{c if rot else 32+c})}}\n')
    text='// Generated exact modular SHA256 graph. See generate.py.\n#![allow(unused_parens)]\n'+helpers
    t,_=emit_function(g,frontier,'shared','input:[u32;8]',arm);text+=t
    for j,row in enumerate(outs):
        t,_=emit_function(g,row,f'lane{j}',f'input:[u32;8],common:&[u32;{len(frontier)}]',arm,{i:f'common[{k}]' for k,i in enumerate(frontier)});text+=t
    text+='pub fn seed_triple(input:[u32;8])->[[u32;8];3] {let c=shared(input);[lane0(input,&c),lane1(input,&c),lane2(input,&c)]}\n'
    for pad in (False,True):
        g=Graph();ps=[g.node('param',i) for i in range(8 if pad else 16)]
        state=ps if pad else list(map(g.const,IV))
        block=[g.const(0x80000000)]+[g.const(0)]*14+[g.const(512)] if pad else ps
        row=g.compress(state,block,'padding' if pad else 'data')
        t,_=emit_function(g,row,'padding_block' if pad else 'data_block',f'input:[u32;{len(ps)}]',arm);text+=t
    text+='pub fn parent(left:[u32;8],right:[u32;8])->[u32;8] {let mut b=[0;16];b[..8].copy_from_slice(&left);b[8..].copy_from_slice(&right);padding_block(data_block(b))}\n'
    dest=HERE/arm;dest.mkdir(exist_ok=True);(dest/'graph.rs').write_text(text)
    main=(ROOT/'guests/src/sha256-merkle-path/main.rs').read_text().replace('../common/mod.rs','../../../../guests/src/common/mod.rs').replace('mod word_sha;\nmod seed_sha;','mod graph;').replace('seed_sha::','graph::').replace('word_sha::','graph::')
    (dest/'main.rs').write_text(main)

def main():
    HERE.mkdir(exist_ok=True);g,out=build()
    corpora=[HERE.parent/'baseline/run/seeds.json',HERE.parent/'wide-word/holdout37-seeds.json']
    seeds={}
    for p in corpora:seeds.update(json.loads(p.read_text()))
    rows=[]
    for name,hx in seeds.items():
        seed=bytes.fromhex(hx);vals=g.eval(seed);actual=b''.join(vals[i].to_bytes(4,'big') for i in out)
        ref=hashlib.sha256(seed).digest()
        for level in range(2):
            s=hashlib.sha256(seed+bytes([level])).digest();ref=hashlib.sha256(s+ref if seed[0]>>level&1 else ref+s).digest()
        if actual!=ref:raise AssertionError(name)
        rows.append({'name':name,'input_sha256':hashlib.sha256(seed).hexdigest(),'output':actual.hex()})
    blocks=[]
    for b in g.blocks:
        order=g.order(b['result']);c=costs(g,order)
        c.update(label=b['label'],rounds=b['rounds'],feed_forward_words=b['feed_forward_words'],constant_schedule_words=sum(g.nodes[x][0]=='const' for x in b['schedule']),partial_known_dynamic_words=sum(0<(g.bits[x][0]|g.bits[x][1])<M for x in order))
        blocks.append(c)
    # Shared seed nodes are counted once in the total direct graph model.
    allorder=set(x for b in g.blocks for x in g.order(b['result']))
    cost=costs(g,sorted(allorder))
    model={'sha_invocations':5,'compression_blocks':7,'all_rounds':448,'full_output_bits':256,'graph_sha256':hashlib.sha256(json.dumps(g.nodes).encode()).hexdigest(),'blocks':blocks,'total':cost,'checks':rows,'known_bits':'Conservative per-bit carry/Boolean propagation; no input-derived partial evaluation','abi':'Four input ECALL2, eight output ECALL3 and exit ECALL93; normalizer and layout unchanged','register_memory':'27 allocatable integer registers upper bound excluding zero/ra/sp/gp/tp; data compression requires16 schedule+8 working+8 feed-forward words before temporaries, so allocation/storage must be costed. State cut payload8*u32=32bytes. Clean boundary eight loads/stores each at most one instruction when base displacement fits; codegen and call saves measured separately.'}
    (HERE/'model.json').write_text(json.dumps(model,indent=2)+'\n')
    for arm in ('clean','dirty','mixed'):emit(arm)
    (HERE/'mixed-model.json').write_text(json.dumps(MIXED,indent=2)+'\n')
    print(f'WHOLE_GRAPH_PASS cases={len(rows)} blocks=7 rounds=448 model_core={cost["direct_dirty_sigma8_core"]} general_lower_bound=False')
if __name__=='__main__':main()
