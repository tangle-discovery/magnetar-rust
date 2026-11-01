#!/usr/bin/env python3
"""Exact symbolic source equivalence for this straight-line assembly pair.

A hash-consed bitvector DAG folds constants and canonicalizes XOR sums.
It compares both full 200-byte outputs for arbitrary four64-bit seed variables.
This is a source-level algebraic certificate, not an independent ISA executor
or a universal instruction lower bound. Native source rebuild/QEMU are separate.
"""
import argparse,hashlib,json,pathlib,sys
D=pathlib.Path(__file__).resolve().parent
MASK=(1<<64)-1
nodes=[];index={}
def intern(v):
 if v not in index:index[v]=len(nodes);nodes.append(v)
 return index[v]
def const(v):return intern(('const',v&MASK))
def value(n):return nodes[n][1] if nodes[n][0]=='const' else None
def operation(op,a,b):
 ca,cb=value(a),value(b)
 if op=='xor':
  terms=set();c=0
  for n in (a,b):
   if value(n) is not None:c^=value(n)
   elif nodes[n][0]=='xor':
    c^=nodes[n][1]
    terms.symmetric_difference_update(nodes[n][2])
   elif n in terms:terms.remove(n)
   else:terms.add(n)
  if not terms:return const(c)
  if not c and len(terms)==1:return next(iter(terms))
  return intern(('xor',c,tuple(sorted(terms))))
 if ca is not None and cb is not None:
  return const({'or':lambda:ca|cb,'and':lambda:ca&cb,'slli':lambda:ca<<cb,'srli':lambda:ca>>cb}[op]())
 if op in ('slli','srli') and cb==0:return a
 if op in ('or','and'):
  if a==b:return a
  a,b=sorted((a,b))
 return intern((op,a,b))
def parse(path):
 s=path.read_text();return [x.strip() for x in s[s.index('_start:')+7:s.index('"#);')].splitlines() if x.strip()]
def execute(path):
 regs={f'x{i}':const(0) for i in range(32)};regs['x2']=const(0xfffff000)
 mem={};out=[];calls=[]
 for ins in parse(path):
  p=ins.replace(',',' ').split();op=p[0]
  if op=='li':regs[p[1]]=const(int(p[2],0))
  elif op=='mv':regs[p[1]]=regs[p[2]]
  elif op in ('xor','or','and'):regs[p[1]]=operation(op,regs[p[2]],regs[p[3]])
  elif op=='xori':regs[p[1]]=operation('xor',regs[p[2]],const(int(p[3],0)))
  elif op in ('slli','srli'):regs[p[1]]=operation(op,regs[p[2]],const(int(p[3],0)))
  elif op in ('sd','ld'):
   off,base=p[2].split('(');base=base[:-1];addr=value(regs[base]);assert addr is not None
   addr=(addr+int(off,0))&MASK
   if op=='sd':mem[addr]=regs[p[1]]
   else:regs[p[1]]=mem.get(addr,const(0))
  elif op=='ecall':
   service=value(regs['x17']);calls.append(service)
   if service==2:
    off=value(regs['x10']);assert off in (0,8,16,24);regs['x10']=intern(('seed',off//8))
   elif service==3:
    assert value(regs['x11'])==8;out.append(regs['x10'])
   elif service==93:assert value(regs['x10'])==0
   else:raise AssertionError(service)
  else:raise AssertionError(ins)
  assert value(regs['x0'])==0
 assert len(out)==25 and calls.count(2)==4 and calls.count(3)==25 and calls[-1]==93
 return out,calls
ap=argparse.ArgumentParser();ap.add_argument('--before',type=pathlib.Path,default=D/'previous-main.rs');ap.add_argument('--after',type=pathlib.Path,default=D/'final-main.rs');ap.add_argument('--out',type=pathlib.Path,default=D/'symbolic.json');args=ap.parse_args()
before=args.before;after=args.after
a,ac=execute(before);b,bc=execute(after)
assert a==b and ac==bc
receipt={'scope':'Exact source-level symbolic equality for arbitrary four seed words; neither independent ISA claim nor universal instruction lower bound.','before_sha256':hashlib.sha256(before.read_bytes()).hexdigest(),'after_sha256':hashlib.sha256(after.read_bytes()).hexdigest(),'output_lanes':len(a),'ecalls':len(ac),'all_seedwords_quantified':True,'dag_nodes':len(nodes),'output_node_ids':a,'equality':a==b,'rules':'64-bit constant folding, XOR associativity/commutativity/cancellation; other bitvector operators are congruent nodes.'}
args.out.write_text(json.dumps(receipt,indent=2)+'\n')
print(f'KECCAK_SYMBOLIC_PASS all_seeds=True output_bytes=200 ecalls=30 dag_nodes={len(nodes)}')
