#!/usr/bin/env python3
"""Bounded straight-line circuit search; timeout is UNKNOWN, never a lower bound."""
import argparse,json,pathlib,time
import z3
p=argparse.ArgumentParser();p.add_argument('--gates',type=int,default=10);p.add_argument('--timeout-ms',type=int,default=60000);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--calibration-pin',action='store_true');a=p.parse_args()
mask=[1,0,1,0,1];width=32;full=(1<<width)-1
inputs=[sum(((v>>j)&1)<<v for v in range(32)) for j in range(5)]
def chi(v):return [v[j]^((1^v[(j+1)%5])&v[(j+2)%5]) for j in range(5)]
n=chi(mask);targets=[0]*5
for v in range(32):
 o=chi([((v>>j)&1)^mask[j] for j in range(5)])
 for j in range(5):targets[j]|=(o[j]^n[j])<<v
# Known eleven-gate control, executed independently on all32 row inputs.
vals=inputs[:];known=[];outputs=[]
for j in range(5):
 b,c=(j+1)%5,(j+2)%5
 if mask[b]!=mask[c]:
  op='and' if mask[b] else 'or';t=vals[b]&vals[c] if op=='and' else vals[b]|vals[c];known.append([op,b,c]);vals.append(t)
 else:
  neg=c if mask[b] else b;known.append(['not',neg,neg]);vals.append(full^vals[neg]);other=b if neg==c else c
  known.append(['and',other,len(vals)-1]);vals.append(vals[other]&vals[-1])
 known.append(['xor',j,len(vals)-1]);vals.append(vals[j]^vals[-1]);outputs.append(len(vals)-1)
assert len(known)==11 and [vals[i] for i in outputs]==targets
s=z3.Tactic('qfbv').solver();s.set(timeout=a.timeout_ms);g=[z3.BitVecVal(x,32) for x in inputs]+[z3.BitVecVal(0,32)];selectors=[]
def select(xs,i):
 r=xs[-1]
 for j in reversed(range(len(xs)-1)):r=z3.If(i==j,xs[j],r)
 return r
for k in range(a.gates):
 x=z3.BitVec(f'a{k}',5);y=z3.BitVec(f'b{k}',5);op=z3.BitVec(f'op{k}',2);s.add(z3.ULT(x,len(g)),z3.ULT(y,len(g)),z3.If(op==3,x==y,z3.ULE(x,y)))
 u,v=select(g,x),select(g,y);g.append(z3.If(op==0,u^v,z3.If(op==1,u&v,z3.If(op==2,u|v,~u))))
 selectors.append((x,y,op))
outs=[z3.BitVec('out'+str(j),5) for j in range(5)]
for j,o in enumerate(outs):s.add(z3.ULT(o,len(g)),select(g,o)==z3.BitVecVal(targets[j],32))
# Every gate must contribute to another gate or an output.
for k in range(a.gates):
 i=6+k;s.add(z3.Or(*[o==i for o in outs],*[q==i for row in selectors[k+1:] for q in row[:2]]))
if a.calibration_pin:
 assert a.gates==11
 cv=lambda n:n+1 if n>=5 else n
 for (x,y,op),(name,b,c) in zip(selectors,known):
  b,c=cv(b),cv(c)
  if name!='not':b,c=sorted((b,c))
  s.add(x==b,y==c,op=={'xor':0,'and':1,'or':2,'not':3}[name])
 for o,v in zip(outs,outputs):s.add(o==cv(v))
t=time.monotonic();result=s.check();r={'z3_version':z3.get_version_string(),'gate_budget':a.gates,'timeout_ms':a.timeout_ms,'elapsed_seconds':time.monotonic()-t,'calibration_pin':a.calibration_pin,'input_mask':mask,'output_mask':n,'operations':['xor','and','or','not'],'calibration':'eleven-gate circuit matches every one of32 row inputs','known_11_gates':known,'known_outputs':outputs,'solver_result':str(result),'universal_strict4096_feasibility':'UNKNOWN','scope':'Bounded 5-bit chi row circuit family only; no full Keccak or ISA lower bound.'}
if result==z3.sat:
 m=s.model();r['circuit']=[[m.eval(x).as_long(),m.eval(y).as_long(),m.eval(op).as_long()] for x,y,op in selectors];r['outputs']=[m.eval(o).as_long() for o in outs]
elif result==z3.unknown:r['reason_unknown']=s.reason_unknown()
if a.calibration_pin:assert result==z3.sat
a.out.write_text(json.dumps(r,indent=2)+'\n');print(f'CHI_SEARCH gates={a.gates} result={result} calibration=PASS universal4096=UNKNOWN',flush=True)
