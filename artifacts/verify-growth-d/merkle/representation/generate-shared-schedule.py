#!/usr/bin/env python3
"""Runtime shared expression DAG for all three SHA seed schedules.

Only seed-independent padding/round constants are folded. No input/output is
precomputed. Full guest comparisons, not DAG node counts, decide promotion.
"""
from pathlib import Path
import runpy, json
from collections import Counter
HERE=Path(__file__).resolve().parent
ns=runpy.run_path(str(HERE/'generate-rotated.py'))
OUT=HERE/'shared-schedule'; OUT.mkdir(exist_ok=True)
base=HERE/'rotated-dag'
U32=(1<<32)-1
nodes=[]; cache={}
def node(op,*args):
    key=(op,*args)
    if key not in cache:
        cache[key]=len(nodes); nodes.append(key)
    return cache[key]
def const(v): return node('const',v&U32)
def rr(v,r): return ((v>>r)|(v<<(32-r)))&U32
def small(k,x):
    kind=nodes[x]
    if kind[0]=='const':
        v=kind[1]; return const(rr(v,7)^rr(v,18)^(v>>3) if k==0 else rr(v,17)^rr(v,19)^(v>>10))
    return node('small'+str(k),x)
def add(*xs):
    flat=[]; c=0
    for x in xs:
        if nodes[x][0]=='add': flat.extend(nodes[x][1:])
        else: flat.append(x)
    terms=[]
    for x in flat:
        if nodes[x][0]=='const': c=(c+nodes[x][1])&U32
        else: terms.append(x)
    if c: terms.append(const(c))
    if not terms: return const(0)
    if len(terms)==1: return terms[0]
    return node('add',*sorted(terms))
seed=[node('seed',i) for i in range(8)]
ws=[seed+[const(word8)]+[const(0)]*6+[const(bitlen)] for word8,bitlen in [(0x80000000,256),(0x00800000,264),(0x01800000,264)]]
for t in range(16,64):
    for w in ws: w.append(add(w[t-16],small(0,w[t-15]),w[t-7],small(1,w[t-2])))
# Prune intermediate flattened add nodes; emit each needed expression once.
needed=set()
def visit(i):
    if i in needed:return
    needed.add(i)
    if nodes[i][0] in ('small0','small1','add'):
        for j in nodes[i][1:]:visit(j)
for w in ws:
    for i in w[8:]:visit(i)
use=Counter(i for w in ws for i in w[8:])
expr=[]; stores={}
for arm,w in enumerate(ws):
    for t,i in enumerate(w[8:],8): stores.setdefault(i,[]).append((arm,t))
for i,n in enumerate(nodes):
    if i not in needed: continue
    op,*args=n
    if op=='seed': val=f'seed[{args[0]}]'
    elif op=='const': val=f'0x{args[0]:08x}u32'
    elif op in ('small0','small1'): val=f'{op}(n{args[0]})'
    else: val=f'n{args[0]}'+''.join(f'.wrapping_add(n{v})' for v in args[1:])
    expr.append(f'let n{i} = {val};')
    expr.extend(f'schedule[{arm}][{t}] = n{i};' for arm,t in stores.get(i,[]))
text=(base/'words.rs').read_text()
text+='''
extern "C" { fn merkle_seed_scheduled(out: *mut u32, schedule: *const u32, prefix: *const u32); }
#[inline(never)]
pub fn seed_hashes(seed: &[u32;8], prefix: &[u32;8]) -> [[u32;8];3] {
    let mut schedule = [[0u32;64];3];
'''+ '\n'.join(expr)+'''
    let mut output = [[0u32;8];3];
    for i in 0..3 { unsafe { merkle_seed_scheduled(output[i].as_mut_ptr(), schedule[i].as_ptr(), prefix.as_ptr()); } }
    output
}
'''
(OUT/'words.rs').write_text(text)
text=(base/'main.rs').read_text().replace('    let mut h = words::hash_seed(&seed, &prefix, 0x80000000, 256);','    let hashes = words::seed_hashes(&seed, &prefix);\n    let mut h = hashes[0];').replace('let s = words::hash_seed(&seed, &prefix, (i << 24) | 0x00800000, 264);','let s = hashes[i as usize + 1];')
(OUT/'main.rs').write_text(text)
asm=ns['asm']; emit=ns['emit']; sigma=ns['sigma']; S=ns['S']; saved=ns['saved']; iv=ns['iv']
emit('.option push\n.option norvc\n.option norelax\n.section .text.merkle_seed_scheduled,"ax",@progbits\n.balign 4\n.global merkle_seed_scheduled\n.type merkle_seed_scheduled,@function\nmerkle_seed_scheduled:\naddi sp, sp, -160')
for i,r in enumerate(saved):emit(f'sd x{r}, {8*i}(sp)')
emit('sd a0, 120(sp)\naddi x5, a1, 0')
for i,r in enumerate(S):emit(f'lw {r}, {4*i}(a2)')
state=S[:]
for t in range(8,64):
    a,b,c,d,e,f,g,h=state
    sigma('x1',e,[6,11,25])
    emit(f'xor x3, {f}, {g}\nand x3, x3, {e}\nxor x3, x3, {g}\naddw x1, x1, x3\naddw x1, x1, {h}')
    emit(f'lw x3, {256+4*t}(x0)\naddw x1, x1, x3\nlw x3, {4*t}(x5)\naddw x1, x1, x3\naddw {d}, {d}, x1')
    sigma('x30',a,[2,13,22])
    emit(f'xor x3, {a}, {b}\nand x4, {a}, {b}\nand x3, x3, {c}\nxor x3, x3, x4\naddw x30, x30, x3\naddw {h}, x1, x30')
    state=[h,a,b,c,d,e,f,g]
emit('ld a0, 120(sp)')
for i,(r,v) in enumerate(zip(state,iv)):
    emit(f'li x1, 0x{v:08x}\naddw x1, {r}, x1\nsw x1, {4*i}(a0)')
for i,r in enumerate(saved):emit(f'ld x{r}, {8*i}(sp)')
emit('addi sp, sp, 160\nret\n.size merkle_seed_scheduled, .-merkle_seed_scheduled\n.option pop')
(OUT/'pair.S').write_text('\n'.join(asm)+'\n')
counts=Counter(nodes[i][0] for i in needed)
report={'scope':'runtime expression graph only; no retired cost claim until execution','nodes':dict(counts),'schedule_slots':168,'distinct_output_nodes':len(use),'multiply_used_output_nodes':sum(v>1 for v in use.values()),'folding':'only padding/length constants; every seed word remains runtime'}
(HERE/'shared-schedule-dag.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
