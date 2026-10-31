"""Rerun isolated stage checks from an immutable source archive, without C3 stubs in production."""
import argparse,hashlib,os,pathlib,subprocess,tarfile,tempfile
p=argparse.ArgumentParser();p.add_argument('repo',nargs='?',default=os.environ.get('MAGNETAR_REPO','/home/agent/workspace/repo'));args=p.parse_args()
repo=pathlib.Path(args.repo).resolve();source='54c858b284bb81f1450f1ef46e6b826fbdefc526'
with tempfile.TemporaryDirectory(prefix='protocol-replay-',dir=repo/'work/proof-size/protocol') as tmp:
 root=pathlib.Path(tmp); archive=root/'source.tar'
 with archive.open('wb') as f:subprocess.run(['git','-C',str(repo),'archive',source],stdout=f,check=True)
 with tarfile.open(archive) as f:f.extractall(root,filter='data')
 env=os.environ.copy();env['RUSTC_WRAPPER']='';env['MAGNETAR_THREADS']='2';env['RAYON_NUM_THREADS']='2'
 # Reuse only dependency caches; Cargo fingerprints every exact archived source.
 env['CARGO_TARGET_DIR']=str(repo/'target/protocol-stage-replay')
 cmd=['cargo','test','--manifest-path','work/proof-size/protocol/stage-check/Cargo.toml','--release','--offline','--locked','--test','field256_stages']
 r=subprocess.run(cmd,cwd=root,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 print(r.stdout)
 if r.returncode or 'test result: ok. 6 passed; 0 failed' not in r.stdout:raise SystemExit('STAGE_REPLAY_FAIL')
 print('STAGE_REPLAY_OK 6 tests; full workspace still blocked by published APIs')
