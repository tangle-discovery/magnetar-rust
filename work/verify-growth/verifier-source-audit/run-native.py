#!/usr/bin/env python3
"""Compile the audit against the offline release and execute it. Run in repo root."""
import json, os, pathlib, subprocess, hashlib,sys
root=pathlib.Path(__file__).resolve().parents[3]
os.chdir(root)
arm=pathlib.Path('work/verify-growth/verifier-source-audit')
env=dict(os.environ,CARGO_HOME='/home/agent/.cargo',RUSTUP_HOME='/home/agent/.rustup',RUSTC_WRAPPER='',RUSTC_WORKSPACE_WRAPPER='')
env['PATH']='/home/agent/.cargo/bin:'+env['PATH']
def run(argv, name):
    with (arm/'artifacts'/name).open('w') as f:
        p=subprocess.run(argv,env=env,stdout=f,stderr=subprocess.STDOUT)
    assert p.returncode==0,(argv,p.returncode)
run(['cargo','build','--release','--offline','--locked'],'build-release.log')
old=json.loads((arm/'artifacts/native-receipt.json').read_text()) if (arm/'artifacts/native-receipt.json').exists() else {}
commands=old.get('compile_commands',{})
hashes=old.get('binary_sha256',{})
selected=sys.argv[1:] or ['native-audit','output-audit','trace-audit','geometry-audit']
assert set(selected)<=set(['native-audit','output-audit','trace-audit','geometry-audit'])
for binary in selected:
    cmd=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency=target/release/deps',str(arm/(binary+'.rs')),'-o',str(arm/'artifacts'/binary)]
    for name in ['mfield','mhash','mpcs','msumcheck','mspartan','mprove','mvm']:
        lib='target/release/lib'+name+'.rlib'
        assert pathlib.Path(lib).exists(),lib
        cmd+=['--extern',name+'='+lib]
    run(cmd,binary+'-compile.log')
    if binary!='trace-audit':run([str(arm/'artifacts'/binary)],binary+'.log')
    commands[binary]=cmd
    hashes[binary]=hashlib.sha256((arm/'artifacts'/binary).read_bytes()).hexdigest()
receipt={'source':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),'crates_tree':subprocess.check_output(['git','rev-parse','HEAD:crates'],text=True).strip(),'compile_commands':commands,'build_command':['cargo','build','--release','--offline','--locked'],'rustc':subprocess.check_output(['rustc','-Vv'],env=env,text=True),'binary_sha256':hashes,'hardware':{'cpuinfo':pathlib.Path('/proc/cpuinfo').read_text(),'cpu.max':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text(),'memory.max':pathlib.Path('/sys/fs/cgroup/memory.max').read_text(),'affinity':sorted(os.sched_getaffinity(0))},'cost':'UNKNOWN','output_comparator_scope':'One warmup then median of five alternating source and research-comparator calls. Counting allocator bytes are cumulative requested heap bytes per call, not RSS. Input pattern i*73+17 modulo 256. No independent rerun or whole-pipeline gain claim.'}
(arm/'artifacts/native-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print((arm/'artifacts/native-audit.log').read_text())
