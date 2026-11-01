#!/usr/bin/env python3
"""Build the exact patch in a detached checkout and rerun native controls."""
import argparse,hashlib,json,os,pathlib,shutil,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[4];PACKET=ROOT/'artifacts/prover-rate/b/virtual'
ap=argparse.ArgumentParser();ap.add_argument('--out',type=pathlib.Path,required=True);a=ap.parse_args()
out=a.out.resolve();out.mkdir(parents=True,exist_ok=False);tree=out/'source';target=out/'target'
env=os.environ.copy();env.pop('RUSTC_WRAPPER',None);env['CARGO_TARGET_DIR']=str(target);env['MAGNETAR_THREADS']='8'
def run(label,cmd,cwd):
    with(out/(label+'.log')).open('w')as log:r=subprocess.run(cmd,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT)
    assert r.returncode==0,(label,cmd,r.returncode)
manifest=json.loads((PACKET/'integration-source.json').read_text())
run('checkout',['git','worktree','add','--detach',str(tree),manifest['patch_base']],ROOT)
run('apply-check',['git','apply','--check',str(PACKET/'integration.patch')],tree)
run('apply',['git','apply',str(PACKET/'integration.patch')],tree)
for rel,spec in manifest['sources'].items():assert hashlib.sha256((tree/rel).read_bytes()).hexdigest()==spec['sha256'],rel
run('build',['cargo','build','--release','--offline','--locked'],tree)
run('mspartan',['cargo','test','--release','--offline','--locked','-p','mspartan'],tree)
run('mpcs',['cargo','test','--release','--offline','--locked','-p','mpcs'],tree)
run('mprove',['cargo','test','--release','--offline','--locked','-p','mprove'],tree)
run('selfcheck',['bash','scripts/selfcheck.sh'],tree)
run('direct-selection',['cargo','run','--release','--offline','--locked','-p','mprove','--example','direct-layout-probe'],tree)
native=out/'native';native.mkdir()
for name in ['proof.bin','vk.bin','public.json']:shutil.copyfile(PACKET/'native'/name,native/name)
run('native-rejections',['python3',str(PACKET/'native_rejections.py'),'--binary',str(target/'release/magnetar-verify'),'--out',str(native)],tree)
run('current-binding',['python3','scripts/check-current-binding.py','--out',str(out/'binding'),'--seed','000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'],tree)
print('VIRTUAL_INTEGRATION_RERUN_PASS security_bits=0 full_NI_bound=UNKNOWN')
