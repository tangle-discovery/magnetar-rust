#!/usr/bin/env python3
"""Capture allowlisted runtime identities and byte hashes; never auth values."""
import hashlib,json,os,platform,socket,subprocess
from datetime import datetime,timezone
from pathlib import Path
root=Path(__file__).resolve().parents[3]
workspace=root.parent
sha=lambda b:hashlib.sha256(b).hexdigest()
def cmd(argv):
 p=subprocess.run(argv,cwd=workspace,text=True,capture_output=True,timeout=45)
 return {'argv':argv,'exit':p.returncode,'stdout_sha256':sha(p.stdout.encode()),'stderr_sha256':sha(p.stderr.encode())},p
rec={'captured_utc':datetime.now(timezone.utc).isoformat(),'hostname':socket.gethostname(),'cwd':str(workspace),'repo_cwd':str(root),'platform':platform.platform(),
 'profile_declarations_are_not_runtime_attestation':True,'credential_source_observed':None,'files':{},'actions':[]}
for argv,key in [(['git','-C',str(root),'branch','--show-current'],'branch'),(['git','-C',str(root),'rev-parse','HEAD'],'commit')]:
 receipt,p=cmd(argv);rec['actions'].append(receipt);rec[key]=p.stdout.strip()
for base in [workspace/'inputs',workspace/'skills',workspace/'.codex/skills']:
 for f in sorted(base.rglob('*')):
  if f.is_file():rec['files'][str(f.relative_to(workspace))]={'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())}
rec['observable_env_identity']={k:os.environ[k] for k in ['CODEX_THREAD_ID','CODEX_SESSION_ID','TANGLE_SANDBOX_ID','SANDBOX_ID','TANGLE_SESSION_ID'] if k in os.environ}
for f in sorted((workspace/'.codex/sessions').glob('*.json')):
 d=json.loads(f.read_text())
 rec['retained_session']={'mount_path':str(f.relative_to(workspace)),'id':d.get('id'),'providerSessionId':d.get('providerSessionId'),'providerSessionHome':d.get('providerSessionHome')}
 home=d.get('providerSessionHome')
 if home:
  logroot=Path(home)/'.codex/sessions'
  for log in logroot.rglob('*.jsonl'):
   if d.get('providerSessionId','MISSING') not in log.name:continue
   selected=[]
   with log.open() as src:
    for line in src:
     try:event=json.loads(line)
     except ValueError:continue
     if event.get('type') not in ['session_meta','turn_context']:continue
     payload=event.get('payload',{})
     keep={k:v for k,v in payload.items() if k in ['id','cwd','model','model_provider','effort','reasoning_effort','cli_version','originator','timestamp'] and isinstance(v,(str,int,bool,type(None)))}
     if keep:selected.append({'event_type':event['type'],'event_timestamp':event.get('timestamp'),'selected_metadata':keep})
   rec['runtime_codex_metadata']={'log_path':str(log),'events':selected[-8:],'scope':'Local Codex runtime metadata, not provider model-serving or credential-source attestation'}
# Read only this continuation's explicitly supplied sandbox id. Never list owner sandboxes.
known_id=rec['branch'].rsplit('/',1)[-1]
allowed={'id','sandboxId','name','status','state','provider','providerSessionId','sessionId','backend','framework','model','modelProvider','reasoningEffort','createdAt','updatedAt','hostname','cwd'}
def select(v,path=''):
 out=[]
 if isinstance(v,dict):
  for k,x in v.items():
   if any(word in k.lower() for word in ['token','credential','secret','password','authorization','cookie','apikey','api_key','authkey']):continue
   child=f'{path}.{k}'.strip('.')
   if k in allowed and isinstance(x,(str,int,float,bool,type(None))):out.append({'field':child,'value':x})
   if isinstance(x,(dict,list)):out.extend(select(x,child))
 elif isinstance(v,list):
  for i,x in enumerate(v):out.extend(select(x,f'{path}[{i}]'))
 return out
for argv,label in [(['/usr/local/bin/tangle','sandbox','get',known_id,'--json'],'sandbox_get'),(['/usr/local/bin/tangle','backend','status',known_id,'--json'],'backend_status')]:
 try:
  receipt,p=cmd(argv)
  try:receipt['allowlisted_fields']=select(json.loads(p.stdout))
  except ValueError:receipt['parse']='non-json; raw output not retained'
 except subprocess.TimeoutExpired:receipt={'argv':argv,'timeout_seconds':45}
 rec['actions'].append(receipt);rec[label]=receipt
rec['materialization_assessment']='Configured branch and observed hostname/Codex session are concrete. A driver placeholder alone is not counted as a live Tangle sandbox. Cloud responses are separate evidence; missing or unmatched identity stays unknown.'
out=root/'artifacts/prover-rate/pcs/native-identity.json'
out.write_text(json.dumps(rec,indent=2)+'\n')
print(json.dumps({'artifact':str(out.relative_to(root)),'sha256':sha(out.read_bytes()),'hostname':rec['hostname'],'branch':rec['branch'],'session':rec.get('retained_session'),'runtime_codex_metadata':rec.get('runtime_codex_metadata'),'cloud_actions':[rec.get('sandbox_get'),rec.get('backend_status')],'mount_file_count':len(rec['files'])},indent=2))
