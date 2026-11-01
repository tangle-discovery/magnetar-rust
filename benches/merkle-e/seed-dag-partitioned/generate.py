#!/usr/bin/env python3
"""Partition the exact shared seed DAG at cross-hash expression boundaries.

Nodes are full32-bit FIPS operations. Constant folding uses only input-free
values; hash-consing reuses equal expressions across seed, seed||0, seed||1.
No host-computed seed, state or output is included in the generated program.
"""
from pathlib import Path
import hashlib, json, re, sys
sys.setrecursionlimit(20000)
HERE=Path(__file__).resolve().parent
base=(HERE.parent/'wide-word/word_sha.rs').read_text()
K=[int(s,16) for s in re.findall(r'0x[0-9a-f]+',re.search(r'const K: \[u32; 64\] = \[(.*?)\];',base,re.S).group(1))]
IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
MASK=(1<<32)-1
nodes=[];memo={};counts={}

def node(op,*args):
    key=(op,)+args
    if key not in memo:
        memo[key]=len(nodes);nodes.append(key);counts[op]=counts.get(op,0)+1
    return memo[key]

def const(x):return node('const',x&MASK)
def rr(x,n):return ((x>>n)|(x<<(32-n)))&MASK

def unary(op,x):
    if nodes[x][0]=='const':
        v=nodes[x][1]
        if op=='big0':v=rr(v,2)^rr(v,13)^rr(v,22)
        if op=='big1':v=rr(v,6)^rr(v,11)^rr(v,25)
        if op=='small0':v=rr(v,7)^rr(v,18)^(v>>3)
        if op=='small1':v=rr(v,17)^rr(v,19)^(v>>10)
        return const(v)
    return node(op,x)

def combine(op,*args):
    flat=[];value=0 if op in ['add','xor'] else MASK
    for a in args:
        if nodes[a][0]=='const':
            v=nodes[a][1]
            if op=='add':value=(value+v)&MASK
            elif op=='xor':value^=v
            else:value&=v
        else:flat.append(a)
    if op=='xor':
        flat=[a for a in sorted(set(flat)) if flat.count(a)%2]
    if op=='and':
        if value==0:return const(0)
        flat=sorted(set(flat))
    if not flat:return const(value)
    if (op in ['add','xor'] and value) or (op=='and' and value!=MASK):flat.append(const(value))
    if len(flat)==1:return flat[0]
    return node(op,*sorted(flat))

seed=[node('input',i) for i in range(8)]
outputs=[]
# These are exactly the32/33-byte padded message shapes in the commission.
for word8,bits in [(0x80000000,256),(0x00800000,264),(0x01800000,264)]:
    w=seed+[const(word8)]+[const(0)]*6+[const(bits)]
    for t in range(16,64):
        w.append(combine('add',w[t-16],unary('small0',w[t-15]),w[t-7],unary('small1',w[t-2])))
    a,b,c,d,e,f,g,h=map(const,IV)
    for t in range(64):
        ch=combine('xor',g,combine('and',e,combine('xor',f,g)))
        maj=combine('xor',combine('and',a,b),combine('and',c,combine('xor',a,b)))
        t1=combine('add',h,unary('big1',e),ch,const(K[t]),w[t])
        t2=combine('add',unary('big0',a),maj)
        a,b,c,d,e,f,g,h=combine('add',t1,t2),a,b,c,combine('add',d,t1),e,f,g
    outputs.append([combine('add',const(iv),v) for iv,v in zip(IV,[a,b,c,d,e,f,g,h])])

# Compute which complete seed digests depend on each full-word expression.
# Cache precisely the shared frontier, then evaluate each hash independently.
# This changes the storage/construction, retaining the identical expression DAG.
masks={}
def mark(i,bit):
    if masks.get(i,0)&bit:return
    masks[i]=masks.get(i,0)|bit
    if nodes[i][0] not in ('const','input'):
        for a in nodes[i][1:]:mark(a,bit)
for lane,row in enumerate(outputs):
    for i in row:mark(i,1<<lane)
frontier=set()
for i,mask in masks.items():
    if mask in (1,2,4) and nodes[i][0] not in ('input','const'):
        frontier.update(a for a in nodes[i][1:] if masks[a] not in (1,2,4) and nodes[a][0] not in ('input','const'))
frontier=sorted(frontier);slots={i:n for n,i in enumerate(frontier)}
def order_for(roots,cut):
    order=[];seen=set()
    def visit(i):
        if i in seen or i in cut:return
        seen.add(i)
        if nodes[i][0] not in ('const','input'):
            for a in nodes[i][1:]:visit(a)
            order.append(i)
    for i in roots:visit(i)
    return order
shared_order=order_for(frontier,set())
if any(masks[i] in (1,2,4) for i in shared_order):raise RuntimeError('shared cache depends on a private node')
def name(i,cut):
    op,arg,*_=nodes[i]
    if op=='const':return f'0x{arg:08x}u32'
    if op=='input':return f'seed[{arg}]'
    if i in cut:return f'common[{slots[i]}]'
    return 'v'+str(i)
def emit(order,cut):
    text=''
    for i in order:
        op,*args=nodes[i];xs=[name(a,cut) for a in args]
        if op=='add':expr=xs[0]+''.join('.wrapping_add('+v+')' for v in xs[1:])
        elif op=='xor':expr=' ^ '.join(xs)
        elif op=='and':expr=' & '.join(xs)
        else:expr=op+'('+xs[0]+')'
        text+=f'    let v{i}:u32={expr};\n'
    return text
helpers=base[base.index('// A duplicated32-bit input'):base.index('macro_rules! round {')]
text='// Exact shared FIPS DAG partitioned by complete seed hash; see generate.py.\n'+helpers
text+=f'\n#[inline(never)]\nfn shared(seed:[u32;8])->[u32;{len(frontier)}] {{\n'
text+=emit(shared_order,set())+'    ['+','.join(name(i,set()) for i in frontier)+']\n}\n'
all_order=list(shared_order);lane_sizes=[]
for lane,row in enumerate(outputs):
    order=order_for(row,set(frontier));all_order+=order;lane_sizes.append(len(order))
    text+=f'\n#[inline(never)]\nfn lane{lane}(seed:[u32;8],common:&[u32;{len(frontier)}])->[u32;8] {{\n'
    text+=emit(order,set(frontier))+'    ['+','.join(name(i,set(frontier)) for i in row)+']\n}\n'
text+='\n#[inline(never)]\npub fn seed_triple(seed:[u32;8])->[[u32;8];3] {\n    let common=shared(seed);\n    [lane0(seed,&common),lane1(seed,&common),lane2(seed,&common)]\n}\n'
if len(all_order)!=len(set(all_order)):raise RuntimeError('dynamic expression recomputed')
order=all_order
(HERE/'joint.rs').write_text(text)
partition_diagnostics={'shared_frontier_words':len(frontier),'shared_dynamic_nodes':len(shared_order),'private_dynamic_nodes':lane_sizes,'all_dynamic_nodes_emitted_once':len(order)==2637,'graph_sha256':hashlib.sha256(json.dumps([nodes,outputs],separators=(',',':')).encode()).hexdigest(),'scope':'No input-specific nodes; same graph as unpartitioned seed-dag; cache full u32 intermediate expressions, not output lookup'}

main=(HERE.parent/'wide-word/main.rs').read_text()
main=main.replace('../common/mod.rs','../../../guests/src/common/mod.rs').replace('mod word_sha;','#[path="../wide-word/word_sha.rs"]\nmod word_sha;\nmod joint;')
main=main.replace('let prefix = word_sha::seed_prefix(seed);\n    let mut h = word_sha::seed_hash(seed, prefix, 0x80000000, 256);','let triple=joint::seed_triple(seed);\n    let mut h=triple[0];').replace('let s = word_sha::seed_hash(seed, prefix, (i << 24) | 0x00800000, 264);','let s=triple[i as usize+1];')
(HERE/'main.rs').write_text(main)
(HERE/'dag-model.json').write_text(json.dumps({'nodes_including_constants_inputs':len(nodes),'emitted_dynamic_nodes':len(order),'node_kinds':counts,'source_sha256':hashlib.sha256(text.encode()).hexdigest(),'partition':partition_diagnostics,'input_seed_words':8,'output_full_digests':3,'partial_or_seed_specific_nodes':0,'scope':'Expression-node counts, not RV64I instruction counts; constants contain only FIPS IV/K and length/padding.'},indent=2)+'\n')
print('SEED_TRIPLE_DAG_GENERATED dynamic_nodes='+str(len(order)))
