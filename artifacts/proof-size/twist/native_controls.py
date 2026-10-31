#!/usr/bin/env python3
"""Compile and rerun actual full-limb Twist proof mutations against native verifier."""
import argparse,hashlib,json,pathlib,subprocess
p=argparse.ArgumentParser();p.add_argument('--repo',required=True);p.add_argument('--native-dir',required=True);p.add_argument('--out',required=True);a=p.parse_args()
repo=pathlib.Path(a.repo).resolve();native=pathlib.Path(a.native_dir).resolve();out=pathlib.Path(a.out).resolve();out.mkdir(parents=True,exist_ok=True)
probe=pathlib.Path(__file__).with_suffix('.rs');deps=repo/'target/release/deps'
cmd=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(deps)]
for name in ['mprove','mfield']:cmd+=['--extern',name+'='+str(repo/'target/release'/('lib'+name+'.rlib'))]
cmd +=[str(probe),'-o',str(out/'probe')]
r=subprocess.run(cmd,capture_output=True,text=True);(out/'compile.log').write_text(r.stdout+r.stderr);assert r.returncode==0,r.stderr
r=subprocess.run([str(out/'probe'),str(native),str(out)],cwd=out,capture_output=True,text=True);(out/'probe.log').write_text(r.stdout+r.stderr);assert r.returncode==0,r.stdout+r.stderr
commands=[]
for f in sorted(out.glob('*.bin')):
 cmd=[str(repo/'target/release/magnetar-verify'),'--vk',str(native/'vk.bin'),'--cycles','4096','--proof',str(f),'--public',str(native/'public.json')]
 r=subprocess.run(cmd,cwd=out,capture_output=True,text=True);assert r.returncode>0,(f,r.stdout,r.stderr)
 commands.append({'case':f.stem,'argv':cmd,'exit':r.returncode,'stderr':r.stderr,'proof_sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
assert len(commands)==27
receipt={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip(),'tracked_diff_sha256':hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=repo)).hexdigest(),'native_receipt':json.loads((native/'receipt.json').read_text()),'probe_sha256':hashlib.sha256(probe.read_bytes()).hexdigest(),'commands':commands,'summary':'TWIST_NATIVE_CONTROLS_PASS honest=1 rejected=27'}
(out/'controls.json').write_text(json.dumps(receipt,indent=2)+'\n');print(receipt['summary'])
