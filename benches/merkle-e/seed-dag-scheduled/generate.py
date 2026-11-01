#!/usr/bin/env python3
"""Schedule the exact shared seed DAG with a bounded ready frontier.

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

# Every scheduled node is identical to the original graph. Only topological
# order and immediate storage of completed digest words change. No graph pruning.
from collections import Counter
sinks={}
for row,values in enumerate(outputs):
    for col,value in enumerate(values):sinks.setdefault(value,[]).append((row,col))
def deps(i):return [] if nodes[i][0] in ('const','input') else [a for a in nodes[i][1:] if nodes[a][0] not in ('const','input')]
needed=set()
def reach(i):
    if i in needed:return
    if nodes[i][0] in ('const','input'):return
    needed.add(i)
    for a in deps(i):reach(a)
for i in sinks:reach(i)
children={i:set(deps(i)) for i in needed}
parents={i:set() for i in needed}
for i in needed:
    for a in children[i]:parents[a].add(i)
# Depth from graph inputs estimates forward progress; deaths minimizes the
# dynamic frontier at this step. This heuristic is not an optimality claim.
depth={}
def height(i):
    if i not in depth:depth[i]=1+max((height(a) for a in children[i]),default=0)
    return depth[i]
for i in needed:height(i)
remaining={i:len(parents[i]) for i in needed}
pending={i:len(children[i]) for i in needed}
ready={i for i,n in pending.items() if not n}
order=[];live=set();peak=0
while ready:
    def score(i):
        deaths=sum(remaining[a]==1 for a in children[i])
        born=int(bool(parents[i]))
        return (deaths-born, depth[i], -i)
    i=max(ready,key=score);ready.remove(i);order.append(i)
    for a in children[i]:
        remaining[a]-=1
        if remaining[a]==0:live.discard(a)
    if remaining[i]:live.add(i)
    peak=max(peak,len(live))
    for parent in parents[i]:
        pending[parent]-=1
        if pending[parent]==0:ready.add(parent)
if len(order)!=len(needed):raise RuntimeError('cyclic/incomplete graph')
# Structural check and fingerprint reject dropped or changed expressions.
position={i:n for n,i in enumerate(order)}
if any(position[a]>=position[i] for i in order for a in children[i]):raise RuntimeError('not topological')
schedule_diagnostics={'algorithm':'greedy maximize last-use deaths minus birth, then forward depth, then stable node id','peak_live_dynamic_words':peak,'all_needed_nodes_emitted_once':len(order)==len(needed),'immediate_full_digest_word_stores':sum(map(len,sinks.values())),'graph_sha256':hashlib.sha256(json.dumps([nodes,outputs],separators=(',',':')).encode()).hexdigest(),'scope':'frontier words are source DAG values, not physical registers or spill counts'}

def name(i):
    op,arg,*_=nodes[i]
    if op=='const':return f'0x{arg:08x}u32'
    if op=='input':return f'seed[{arg}]'
    return 'v'+str(i)

helpers=base[base.index('// A duplicated32-bit input'):base.index('macro_rules! round {')]
text='// Generated full-width FIPS SHA256 DAG; see generate.py.\n'+helpers
text+='\n#[inline(never)]\npub fn seed_triple(seed:[u32;8])->[[u32;8];3] {\n'
text+='    let mut output=[[0u32;8];3];\n'
for i in order:
    op,*args=nodes[i];xs=[name(a) for a in args]
    if op=='add':expr=xs[0]+''.join('.wrapping_add('+v+')' for v in xs[1:])
    elif op=='xor':expr=' ^ '.join(xs)
    elif op=='and':expr=' & '.join(xs)
    else:expr=op+'('+xs[0]+')'
    text+=f'    let v{i}:u32={expr};\n'
    for row,col in sinks.get(i,[]):
        text+=f'    output[{row}][{col}]=v{i};\n'
text+='    output\n}\n'
(HERE/'joint.rs').write_text(text)
main=(HERE.parent/'wide-word/main.rs').read_text()
main=main.replace('../common/mod.rs','../../../guests/src/common/mod.rs').replace('mod word_sha;','#[path="../wide-word/word_sha.rs"]\nmod word_sha;\nmod joint;')
main=main.replace('let prefix = word_sha::seed_prefix(seed);\n    let mut h = word_sha::seed_hash(seed, prefix, 0x80000000, 256);','let triple=joint::seed_triple(seed);\n    let mut h=triple[0];').replace('let s = word_sha::seed_hash(seed, prefix, (i << 24) | 0x00800000, 264);','let s=triple[i as usize+1];')
(HERE/'main.rs').write_text(main)
(HERE/'dag-model.json').write_text(json.dumps({'nodes_including_constants_inputs':len(nodes),'emitted_dynamic_nodes':len(order),'node_kinds':counts,'source_sha256':hashlib.sha256(text.encode()).hexdigest(),'schedule':schedule_diagnostics,'input_seed_words':8,'output_full_digests':3,'partial_or_seed_specific_nodes':0,'scope':'Expression-node counts, not RV64I instruction counts; constants contain only FIPS IV/K and length/padding.'},indent=2)+'\n')
print('SEED_TRIPLE_DAG_GENERATED dynamic_nodes='+str(len(order)))
