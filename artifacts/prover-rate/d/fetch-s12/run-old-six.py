#!/usr/bin/env python3
"""Recheck the retained six consumers without changing their source/proofs."""
import os,pathlib,shutil,subprocess,sys
root=pathlib.Path.cwd().resolve()
w=pathlib.Path(sys.argv[1]).resolve()
out=pathlib.Path(sys.argv[2]).resolve()
assert subprocess.check_output(['git','-C',str(w),'rev-parse','HEAD'],text=True).strip()=='3ddd1e1970d409f3d807eaa2a67f301c0d675061'
out.mkdir(parents=True,exist_ok=True)
target=root/'target/fetch-retained/debug'
env=dict(os.environ,RUSTC_WRAPPER='',MAGNETAR_THREADS='2',CARGO_TARGET_DIR=str(target.parent))
subprocess.run(['/opt/cache/cargo/bin/cargo','build','--offline','--locked','--workspace','--lib'],cwd=w,env=env,check=True)
cmd=['/opt/cache/cargo/bin/rustc','--edition=2021','-C','opt-level=2','-L','dependency='+str(target/'deps')]
for c in ('mprove','mpcs','mspartan','mfield','mhash','mpoly','msumcheck','marith','mvm'):
    cmd+=['--extern',c+'='+str(target/('lib'+c+'.rlib'))]
binary=root/'target/fetch-old-native'
cmd+=[str(w/'artifacts/prover-rate/d/virtual/advance/native-projection.rs'),'-o',str(binary)]
subprocess.run(cmd,cwd=w,env=env,check=True)
src=w/'artifacts/prover-rate/d/virtual/resume-s6/step3-native'
for n in ('input.bin','vk.bin','proof.bin','public.json'):shutil.copyfile(src/n,out/n)
args=[str(out/n) for n in ('input.bin','vk.bin','proof.bin','public.json')]
subprocess.run([str(binary),str(w/'guests/wide/w-store-parity.elf')]+args,cwd=w,env=env,check=True)
subprocess.run([str(binary),'--verify-lower']+args,cwd=w,env=env,check=True)
