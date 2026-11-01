#!/usr/bin/env python3
"""Matched diagnostic proofs, including honest and statement/proof rejections."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,time,resource
R=Path(__file__).resolve().parents[4];D=Path(__file__).resolve().parent
arm=sys.argv[1];image=Path(sys.argv[2]).resolve();out=D/(arm+'-proof');out.mkdir(exist_ok=False)
seed=bytes.fromhex(json.loads((D/'seeds.json').read_text())['fresh-0']);(out/'seed.bin').write_bytes(seed)
rows=[]
def call(label,args,accept=True):
 start=time.monotonic();cmd=list(map(str,args))
 stdout_path=out/(label+'.stdout');stderr_path=out/(label+'.stderr')
 with stdout_path.open('w') as stdout_file,stderr_path.open('w') as stderr_file:
  process=subprocess.Popen(cmd,cwd=out,stdout=stdout_file,stderr=stderr_file)
  _,status,usage=os.wait4(process.pid,0)
  process.returncode=os.waitstatus_to_exitcode(status)
 p=subprocess.CompletedProcess(cmd,process.returncode,stdout_path.read_text(),stderr_path.read_text())
 rows.append({'label':label,'argv':cmd,'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr,'wall_seconds':time.monotonic()-start,'cpu_user_seconds':usage.ru_utime,'cpu_system_seconds':usage.ru_stime,'peak_rss_kib':usage.ru_maxrss});save()
 assert (p.returncode==0)==accept,rows[-1]
 return p

def save():
 (out/'receipt.json').write_text(json.dumps({'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip(),'elf_sha256':hashlib.sha256(image.read_bytes()).hexdigest(),'seed':seed.hex(),'requested_cycles':8192,'strict4096fit':False,'scope':'Matched diagnostic8192 proof; not strict4096 acceptance or full-system soundness.','binary_sha256':{n:hashlib.sha256((R/'target/release'/n).read_bytes()).hexdigest() for n in ['magnetar-prove','magnetar-verify','magnetar-preprocess']},'calls':rows,'file_bytes':{p.name:p.stat().st_size for p in out.iterdir() if p.is_file() and p.name!='receipt.json'}},indent=2)+'\n')
bin=R/'target/release';vk=out/'vk.bin';pr=out/'proof.bin';pub=out/'public.json'
call('preprocess',[bin/'magnetar-preprocess','--program',image,'--vk',vk]);assert vk.stat().st_size<=4096
call('prove8192',[bin/'magnetar-prove','--program',image,'--input',out/'seed.bin','--cycles',8192,'--proof',pr,'--public',pub])

def verify(label,proof=pr,public=pub,cycles=8192,key=vk,accept=False):
 return call(label,[bin/'magnetar-verify','--vk',key,'--cycles',cycles,'--proof',proof,'--public',public],accept)
verify('honest',accept=True)
from importlib.machinery import SourceFileLoader
models=SourceFileLoader('frozen_models',str(R/'artifacts/reference-rv64i/frozen/models.py')).load_module()
public=json.loads(pub.read_text());assert public['output']==models.m_keccak(seed).hex()
for name,field in [('wrong-input','input'),('wrong-output','output')]:
 bad=dict(public);b=bytearray.fromhex(bad[field]);b[0]^=1;bad[field]=b.hex();path=out/(name+'.json');path.write_text(json.dumps(bad));verify(name,public=path)
bad=bytearray(pr.read_bytes());bad[len(bad)//2]^=1;(out/'modified.bin').write_bytes(bad);verify('modified-proof',proof=out/'modified.bin')
verify('wrong-request',cycles=4096)
call('other-preprocess',[bin/'magnetar-preprocess','--program',R/'guests/fibonacci.elf','--vk',out/'other.vk'])
verify('wrong-key',key=out/'other.vk')
call('strict4096',[bin/'magnetar-prove','--program',image,'--input',out/'seed.bin','--cycles',4096,'--proof',out/'budget.proof','--public',out/'budget.json'],False)
assert not (out/'budget.proof').exists() and not (out/'budget.json').exists()
save();print(f'KECCAK_DIAGNOSTIC_PROOF_PASS arm={arm} bytes={pr.stat().st_size} vk={vk.stat().st_size} strict4096=REJECT')
