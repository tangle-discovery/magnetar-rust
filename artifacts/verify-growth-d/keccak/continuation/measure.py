#!/usr/bin/env python3
"""Count/halt/output instrument; compares output as data and retains raw calls."""
import argparse,hashlib,json,os,pathlib,re,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parents[4]
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i'))
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/frozen'))
from models import m_keccak
from qemu_abi import execute,engine_path,engine_env

def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--elf',type=pathlib.Path,required=True);ap.add_argument('--source',type=pathlib.Path,required=True);ap.add_argument('--out',type=pathlib.Path,required=True);ap.add_argument('--qemu',action='store_true');args=ap.parse_args()
 image=args.elf.resolve();out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
 seeds=json.loads((ROOT/'artifacts/verify-growth-d/keccak/continuation/seeds.json').read_text()); rows=[]
 def call(cmd):
  p=subprocess.run(list(map(str,cmd)),capture_output=True,text=True,timeout=120)
  return {'argv':list(map(str,cmd)),'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
 counts=[]
 for label,seed in seeds.items():
  expected=m_keccak(bytes.fromhex(seed)).hex();assert len(expected)==400
  full=call([ROOT/'target/release/rvrun',image,seed,'--cycles',8192]);assert full['exit']==0 and full['stdout'].strip()==expected,full
  n=int(re.search(r'^cycles: ([0-9]+)$',full['stderr'],re.M)[1]);counts.append(n)
  checks=[]
  for cap in [n,n-1,4096,0]:
   cli=call([ROOT/'target/release/rvrun',image,seed,'--cycles',cap]);native_call=call([ROOT/'target/keccak-native-d',image,seed,cap]);assert native_call['exit']==0
   native=json.loads(native_call['stdout']);halted=cap>=n
   assert native['halted']==halted and native['retired']==min(cap,n)
   assert (cli['exit']==0)==halted
   if halted:assert native['output']==expected==cli['stdout'].strip()
   else:assert cli['stdout']=='' and 'guest did not halt within' in cli['stderr']
   checks.append({'cap':cap,'rvrun':cli,'native':native_call})
  qemu=None
  if args.qemu:
   got,ecalls=execute(image,bytes.fromhex(seed),out/(label+'.qemu.jsonl'))
   assert got.hex()==expected and len(got)==200
   qemu={'output_hex':got.hex(),'ecalls':ecalls}
  rows.append({'label':label,'seed_hex':seed,'expected_hex':expected,'full':full,'checks':checks,'qemu':qemu})
 report={'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'source_sha256':sha(args.source),'elf_sha256':sha(image),'runner_sha256':sha(ROOT/'target/release/rvrun'),'helper_sha256':sha(ROOT/'target/keccak-native-d'),'seed_sha256':sha(ROOT/'artifacts/verify-growth-d/keccak/continuation/seeds.json'),'counts':sorted(set(counts)),'strict4096fit':all(n<=4096 for n in counts),'qemu_version':subprocess.check_output([str(engine_path()),'--version'],env=engine_env(),text=True).splitlines()[0] if args.qemu else None,'scope':'This worker remeasurement with independent QEMU engine and frozen output model; finite seeds do not prove universal equivalence; no universal lower bound. Larger budget is diagnostic only.','rows':rows}
 (out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
 print(f'KECCAK_MEASURE_PASS retired={report["counts"]} strict4096fit={report["strict4096fit"]} inputs={len(rows)} independent_qemu={args.qemu}')
if __name__=='__main__':main()
