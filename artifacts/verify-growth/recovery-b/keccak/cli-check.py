#!/usr/bin/env python3
"""Candidate native CLI honest/rejection controls; diagnostic8192 != gate4096."""
from pathlib import Path
import subprocess,hashlib,json,platform,datetime,sys
ROOT=Path(__file__).resolve().parents[4]; HERE=Path(__file__).resolve().parent
arm=sys.argv[1]; D=HERE/(arm+'-cli-controls'); RESUME='--resume' in sys.argv; D.mkdir(exist_ok=RESUME); (D/'verify-cwd').mkdir(exist_ok=RESUME)
seed=bytes.fromhex(json.loads((HERE/'fresh-seeds.json').read_text())['fresh-0']);(D/'seed.bin').write_bytes(seed)
rows=[]
def cmd(label,argv,accept,cwd=None):
 if RESUME and (D/(label+'.log')).exists():
  row=json.loads((D/(label+'.log')).read_text());assert row['argv']==[str(x) for x in argv];assert row['cwd']==str(cwd or ROOT);assert (row['returncode']==0)==accept;rows.append(row);return None
 p=subprocess.run([str(x) for x in argv],cwd=cwd or ROOT,capture_output=True,text=True)
 row=dict(label=label,argv=[str(x) for x in argv],cwd=str(cwd or ROOT),returncode=p.returncode,stdout=p.stdout,stderr=p.stderr);rows.append(row)
 (D/(label+'.log')).write_text(json.dumps(row,indent=2)+'\n')
 assert (p.returncode==0)==accept,row
 return p
b=ROOT/'target/release';elf=HERE/arm/'keccak-f1600.elf'
cmd('preprocess',[b/'magnetar-preprocess','--program',elf,'--vk',D/'candidate.vk'],True)
assert (D/'candidate.vk').stat().st_size<=4096
cmd('budget4096',[b/'magnetar-prove','--program',elf,'--input',D/'seed.bin','--cycles','4096','--proof',D/'budget4096.proof','--public',D/'budget4096.public.json'],False)
assert not (D/'budget4096.proof').exists()
assert not (D/'budget4096.public.json').exists()
cmd('honest8192',[b/'magnetar-prove','--program',elf,'--input',D/'seed.bin','--cycles','8192','--proof',D/'honest.proof','--public',D/'public.json'],True)
import sys
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/frozen'))
from models import m_keccak
pub=json.loads((D/'public.json').read_text());assert pub['output']==m_keccak(seed).hex()
def verify(label,public,proof,cycles=8192,vk=D/'candidate.vk',accept=False):
 return cmd(label,[b/'magnetar-verify','--vk',vk,'--cycles',str(cycles),'--proof',proof,'--public',public],accept,cwd=D/'verify-cwd')
verify('verify-honest',D/'public.json',D/'honest.proof',accept=True)
for label,key in [('wrong-output','output'),('wrong-input','input'),('wrong-program','program')]:
 mod=pub.copy();v=bytearray.fromhex(mod[key]);v[0]^=1;mod[key]=v.hex();path=D/(label+'.json');path.write_text(json.dumps(mod)+'\n');verify(label,path,D/'honest.proof')
verify('wrong-request',D/'public.json',D/'honest.proof',cycles=4096)
proof=bytearray((D/'honest.proof').read_bytes());proof[len(proof)//2]^=1;(D/'wrong.proof').write_bytes(proof);verify('wrong-proof',D/'public.json',D/'wrong.proof')
cmd('other-key',[b/'magnetar-preprocess','--program',ROOT/'guests/fibonacci.elf','--vk',D/'other.vk'],True)
verify('wrong-key',D/'public.json',D/'honest.proof',vk=D/'other.vk')
hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in D.rglob('*') if p.is_file()}
for p in [elf,HERE/arm/'main.rs',Path(__file__),b/'magnetar-preprocess',b/'magnetar-prove',b/'magnetar-verify']:hashes[str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
(D/'receipt.json').write_text(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),host=platform.node(),platform=platform.platform(),session=json.loads((HERE/'session.json').read_text()),seed_hex=seed.hex(),source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),source_status=subprocess.check_output(['git','status','--short'],cwd=ROOT,text=True),hashes=hashes,rows=rows,scope='honest diagnostic8192 acceptance and concrete rejections; strict4096 rejected; no security claim or OS read-denial claim'),indent=2)+'\n')
print('CANDIDATE_NATIVE_CLI_CONTROLS_PASS diagnostic8192_accept=True budget4096_reject=True output_input_key_proof_request_reject=True')
