#!/usr/bin/env python3
"""Recompute CLI audit verdicts from native records, proof headers and bytes."""
import argparse, hashlib, json, math, pathlib, re, statistics, struct, tempfile, shutil
R=pathlib.Path(__file__).resolve().parents[3]
O=R/'benches/verify-growth/ladder/strict'
def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def mapped(s,cwd):return R/pathlib.Path(s).relative_to(cwd)
def rec(label,expected,jail=False):
 p=O/(label+'.json');r=read(p);assert r['exit']==expected,(label,r['exit'],expected)
 for k in ['cold_ms','cpu_ms','user_ms','system_ms','maxrss_kib']:
  assert isinstance(r[k],(int,float)) and math.isfinite(r[k]) and r[k]>=0,(label,k)
 assert r['cold_ms']>0 and r['cpu_ms']>0 and r['maxrss_kib']>0,label
 assert r['affinity']==list(range(8)) and r['settings']['MAGNETAR_THREADS']=='8' and r['settings']['RAYON_NUM_THREADS']=='8',label
 for ext in ['stdout','stderr']:
  assert sha(p.with_suffix('.'+ext))==r[ext+'_sha256'],(label,ext)
 if jail:
  assert isinstance(r['isolation'],dict),label
  err=p.with_suffix('.stderr').read_text()
  assert 'LANDLOCK ABI 4 forbidden program/source open: EACCES' in err,label
  if expected==1:assert 'magnetar-verify: REJECT' in err and 'panicked' not in err,label
 # Every supplied proof/public/key/input/program byte sequence is bound.
 for s,v in r['input_artifacts'].items():
  f=mapped(s,r['cwd']);assert f.exists() and sha(f)==v['sha256'] and f.stat().st_size==v['bytes'],(label,s)
 return r
def header(d):
 b=(d/'proof.bin').read_bytes();magic,ver,lt,n=struct.unpack_from('<4sIII',b)
 assert magic==b'MAGP' and ver==1
 return 1<<lt,n,len(b)
def assess():
 snap=read(O/'snapshot.json')
 for p,h in snap['source'].items():assert sha(R/p)==h,('source drift',p)
 rec('required-build',0);rec('selfcheck',0)
 assert 'PASS=14 FAIL=0 SKIP=0' in (O/'selfcheck.stdout').read_text()
 table=[];focused=0
 for k in [12,14]:
  d=O/f'fresh-e{k}';ind=read(d/'independent.json');t,n,size=header(d)
  assert t==1<<k and n==ind['retired'] and n==16+5*ind['iterations']
  pub=read(d/'public.json');assert pub['output']==ind['output'] and pub['input']==(d/'input.bin').read_bytes().hex()
  rec(f'fresh-e{k}/prove-at-retired',0)
  for v in [n-1,1,0,n,n+1,t,t+1,2*t,4294967295]:rec(f'isolation-fixed/fresh-e{k}/verify-{v}',0 if v>=n else 1,True)
  for v in [n-1,1,0]:
   rec(f'fresh-e{k}/prove-reject-{v}',1)
   assert not (d/f'over-{v}.bin').exists() and not (d/f'over-{v}.json').exists()
  rec(f'fresh-e{k}/prove-loose',0);assert (d/'loose.bin').read_bytes()==(d/'proof.bin').read_bytes()
  muts=sorted((O/'isolation-fixed'/f'fresh-e{k}').glob('mutate-*.json'))
  assert len(muts)==40,(k,len(muts))
  for p in muts:rec(str(p.relative_to(O).with_suffix('')),1,True)
  for v in ['cross-program','cross-program-matching']:rec(f'isolation-fixed/fresh-e{k}/{v}',1,True)
  focused+=len(muts)+2
  samples=[rec(f'isolation-fixed/fresh-e{k}/cold-{i}',0,True) for i in range(3)]
  rec(f'isolation-fixed/fresh-e{k}/warm',0,True)
  warm=[float(x) for x in re.findall(r'run [234]/4 ([0-9.]+) ms ACCEPT',(O/f'isolation-fixed/fresh-e{k}/warm.stderr').read_text())];assert len(warm)==3
  table.append({'source':read(d/'prove-at-retired.json')['source_commit'],'input_sha256':sha(d/'input.bin'),'T':t,'retired':n,'proof_bytes':size,
   'cold_ms':statistics.median(x['cold_ms'] for x in samples),'cpu_ms':statistics.median(x['cpu_ms'] for x in samples),'warm_ms':statistics.median(warm),'rejects':42})
 d=O.parent/'e20';t,n,size=header(d)
 for v in [0,1,n-1,n,t,t+1]:rec(f'isolation-fixed/retained-e20/verify-{v}',0 if v>=n else 1,True)
 guests=read(R/'magnetar.json')['guests'];rows=read(O/'matrix-summary.json');assert set(x['guest'] for x in rows)==set(guests) and len(rows)==15
 incompatible=[]
 for row in rows:
  name=row['guest'];d=O/'matrix'/name;t,n,size=header(d)
  assert sha(d/'program.elf')==sha(R/guests[name])==row['program_sha256']
  assert sha(d/'input.bin')==row['input_sha256'] and n==row['retired'] and t==row['T'] and size==row['proof_bytes']
  for fname,key in [('proof.bin','proof_sha256'),('public.json','public_sha256'),('vk.bin','vk_sha256')]:assert sha(d/fname)==row[key]
  ref=rec(f'matrix/{name}/reference',0);refn=int(re.search(r'cycles: (\d+)',(d/'reference.stderr').read_text()).group(1));assert n==refn
  assert (d/'reference.stdout').read_text().strip()==read(d/'public.json')['output']==row['output']
  rec(f'matrix/{name}/original-4096',0);rec(f'matrix/{name}/original-verify-4096',0,True)
  rec(f'matrix/{name}/strict-4096',0 if n<=4096 else 1)
  rec(f'matrix/{name}/strict-verify-at-retired',0,True);rec(f'matrix/{name}/strict-verify-below-retired',1,True)
  if n>4096:
   incompatible.append(name);rec(f'matrix/{name}/strict-original-proof-4096',1,True);rec(f'matrix/{name}/strict-at-retired',0)
  for label in ['original-verify-4096','strict-verify-at-retired','strict-verify-below-retired']:
   forbidden=read(d/(label+'.json'))['isolation']['forbidden'];assert forbidden[0]==str(d/'program.elf')
 assert set(incompatible)=={'keccak-f1600','sha256-merkle-path'},incompatible
 d=O/'legacy-audit';t,n,size=header(d)
 rec('legacy-build',0);rec('legacy-prove',0)
 for v in [0,1,n-1,n,4096,4097,8192,4294967295]:rec(f'legacy-audit/verify-{v}',0 if v>=n else 1,True)
 result={'table':table,'focused_fresh_rejections':focused,'public_guests':15,'public4096_strict_incompatible':incompatible,'same_physical_host_as_baseline':'UNKNOWN','hidden_verdict':'UNKNOWN'}
 return result

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--calibrate',action='store_true');a=ap.parse_args()
 result=assess()
 if a.calibrate:
  p=O/'isolation-fixed/fresh-e12/verify-3070.json';saved=p.read_bytes()
  for mode in ['exit','nan','blank']:
   try:
    d=json.loads(saved)
    if mode=='exit':d['exit']=0
    elif mode=='nan':d['cold_ms']=float('nan')
    else:d['cold_ms']=''
    p.write_text(json.dumps(d))
    try:assess()
    except (AssertionError,TypeError):print('CALIBRATION REFUSED',mode)
    else:raise RuntimeError('degraded record accepted: '+mode)
   finally:p.write_bytes(saved)
  q=p.with_name('verify-3070.missing');p.rename(q)
  try:
   try:assess()
   except FileNotFoundError:print('CALIBRATION REFUSED missing')
   else:raise RuntimeError('missing record accepted')
  finally:q.rename(p)
 (O/'assessment.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps(result,indent=2));print('STRICT CLI AUDIT PASS; UNPROMOTED')
if __name__=='__main__':main()
