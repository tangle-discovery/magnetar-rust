#!/usr/bin/env python3
"""Freeze source/contract seams; inspection evidence, not a forgery certificate."""
import hashlib,json,math,pathlib,subprocess
R=pathlib.Path(__file__).resolve().parents[3]; O=R/'benches/verify-growth/ladder'
spec={
'crates/mprove/src/bin/magnetar-verify.rs':[(62,95)],
'crates/mprove/src/bin/magnetar-prove.rs':[(132,157)],
'crates/mprove/src/protocol3.rs':[(68,125),(653,673),(690,706)],
'crates/mprove/src/c3.rs':[(403,418),(510,526),(895,915),(1054,1088),(1176,1183),(1296,1319)],
'crates/mprove/src/pcs.rs':[(647,665),(715,746),(783,807)],
'crates/mpcs/src/params.rs':[(131,160)],
'crates/mprove/src/engine.rs':[(40,75)]}
res={}
for name,intervals in spec.items():
 data=(R/name).read_bytes();lines=data.decode().splitlines()
 res[name]={'sha256':hashlib.sha256(data).hexdigest(),'excerpts':[{'line':a,'text':'\n'.join(lines[a-1:b])} for a,b in intervals]}
# Freeze raw primary wording and evidence of the inherited floor disclosure.
for name,path,needle in [('commission','/home/agent/inputs/commission.md','Exit must occur within'),('prior_handoff','/home/agent/inputs/sources/handoff.md','floor'),('architecture',str(R/'docs/ARCHITECTURE.md'),'FLOOR')]:
 data=pathlib.Path(path).read_bytes(); lines=data.decode().splitlines();hits=[]
 for n,line in enumerate(lines,1):
  if needle.lower() in line.lower():hits.append({'line':n,'text':'\n'.join(lines[max(0,n-2):n+3])})
 res[name]={'sha256':hashlib.sha256(data).hexdigest(),'excerpts':hits}
q=149;rho=1/8;bits=q*math.log2(2/(1+rho))
res['parameters']={'queries':q,'rate':rho,'per_level_bits':bits,'ten_level_union_bits':bits-math.log2(10),'scope':'Numerical RS bound only; does not repair commitment order or prove whole-stack theorem.'}
res['source']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip()
print(json.dumps(res,indent=2))
