#!/usr/bin/env python3
"""Freeze, gate, launch once, and finalize the authorized joint-v5 e20 run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/joint-v5-e20'
SRC=ROOT.parent/'joint-v5-e20-src'
TARGET=ROOT.parent/'joint-v5-e20-target'
SOURCE='62beb81228ceee4b4e23e453912b254a4f4640a5'
EVIDENCE_SOURCE='83a8047948b598676863259dc58cee4f66a8c068'
TREE='36f3fe2b8932ceaf181920702fc5c860c89d2282'
ENV=dict(os.environ,PATH='/opt/cache/cargo/bin:'+os.environ['PATH'],CARGO_TARGET_DIR=str(TARGET),MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
for key in ['RUSTC_WRAPPER','BASH_ENV','MAGNETAR_FIELD_COUNTS']:ENV.pop(key,None)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def read(p):return json.loads(Path(p).read_text())
def command(argv,log,cwd=SRC,expected=0):
    argv=[str(x) for x in argv];start=time.time()
    with (OUT/log).open('w') as f:p=subprocess.run(argv,cwd=cwd,env=ENV,stdout=f,stderr=subprocess.STDOUT)
    item={'argv':argv,'cwd':str(cwd),'exit_code':p.returncode,'expected_exit':expected,'log':str(log),'start_unix':start,'end_unix':time.time()}
    with (OUT/'commands.jsonl').open('a') as f:f.write(json.dumps(item)+'\n')
    print(json.dumps(item),flush=True);assert p.returncode==expected,item
    return item
def controls(dest,bins):
    command([bins/'magnetar-verify','--vk',dest/'vk.bin','--cycles',dest.name=='gate' and '4096' or '1048576','--proof',dest/'proof.bin','--public',dest/'public.json'],str(dest.relative_to(OUT)/'separate-honest.log'),cwd=dest)
    command([OUT/'tools/joint-controls',dest/'vk.bin',dest/'proof.bin',dest/'public.json',dest],str(dest.relative_to(OUT)/'geometry.json'))
    public=read(dest/'public.json');data=bytearray.fromhex(public['output']);data[0]^=1;public['output']=data.hex();(dest/'changed-public.json').write_text(json.dumps(public)+'\n')
    cycles='4096' if dest.name=='gate' else '1048576'
    for name in ['source-G','source-ROM','source-RAM0','shared-terminal','changed-public','changed-request']:
        proof=dest/(name+'.bin') if name.startswith('source-') or name=='shared-terminal' else dest/'proof.bin'
        pj=dest/'changed-public.json' if name=='changed-public' else dest/'public.json'
        request=str(int(cycles)-1) if name=='changed-request' else cycles
        command([bins/'magnetar-verify','--vk',dest/'vk.bin','--cycles',request,'--proof',proof,'--public',pj],str(dest.relative_to(OUT)/(name+'.log')),cwd=dest,expected=1)
        assert 'REJECT' in (dest/(name+'.log')).read_text()
def prepare():
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=SRC,text=True).strip()==SOURCE
    assert subprocess.check_output(['git','rev-parse','HEAD:crates'],cwd=SRC,text=True).strip()==TREE
    assert not subprocess.check_output(['git','diff','--','crates','vendor','Cargo.toml','Cargo.lock','.cargo','guests'],cwd=SRC)
    assert (OUT/'selfcheck.exit').read_text().strip()=='0'
    assert 'PASS=14 FAIL=0 SKIP=0' in (OUT/'selfcheck.log').read_text()
    assert 'NATIVE_CURRENT_BINDING_PASS' in (OUT/'current-binding.log').read_text()
    for rel in ['bench-results/d/joint-v5-freeze/freeze.json','bench-results/d/joint-v5-e16/identity.json','bench-results/d/joint-v5-e16/public.json','bench-results/d/joint-v5-e16/stages.json']:
        p=OUT/'root-e16'/Path(rel).name;p.parent.mkdir(exist_ok=True)
        p.write_bytes(subprocess.check_output(['git','show',EVIDENCE_SOURCE+':'+rel],cwd=ROOT))
    rootfreeze=read(OUT/'root-e16/freeze.json');rootpublic=read(OUT/'root-e16/public.json');identity=read(OUT/'root-e16/identity.json')
    for name,digest in rootfreeze['source_files'].items():
        if name.startswith(('crates/','vendor/','.cargo/')) or name in ['Cargo.toml','Cargo.lock']:assert sha(SRC/name)==digest,name
    (OUT/'input.bin').write_bytes(bytes.fromhex(rootpublic['input']))
    assert sha(OUT/'input.bin')==identity['input_sha256']
    assert sha(SRC/'guests/scale/bin/fibonacci-scale.e16.elf')==identity['elf_sha256']
    tools=OUT/'tools';tools.mkdir(exist_ok=False)
    base=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(TARGET/'release/deps')]
    for name,source,crates in [('trace-receipt',SRC/'artifacts/root-j/release-profile/trace_receipt.rs',['mprove','mvm','mpcs']),('joint-controls',ROOT/'benches/prover-profile/joint_profile_controls.rs',['mprove','mvm','mpcs','mfield'])]:
        cmd=base.copy()
        for cr in crates:cmd+=['--extern',cr+'='+str(TARGET/('release/lib'+cr+'.rlib'))]
        command(cmd+[source,'-o',tools/name],name+'-build.log')
    command(['python3',SRC/'benches/prover-profile/calibrate_d.py'],'calibration.json')
    gate=OUT/'gate';gate.mkdir(exist_ok=False);bins=TARGET/'release'
    command([bins/'magnetar-preprocess','--program',SRC/'guests/scale/bin/fibonacci-scale.e12.elf','--vk',gate/'vk.bin'],'gate/preprocess.log')
    command([bins/'magnetar-prove','--program',SRC/'guests/scale/bin/fibonacci-scale.e12.elf','--input',OUT/'input.bin','--cycles','4096','--proof',gate/'proof.bin','--public',gate/'public.json'],'gate/prove.log')
    controls(gate,bins)
    command([tools/'trace-receipt',SRC/'guests/scale/bin/fibonacci-scale.e20.elf',OUT/'input.bin','1048576'],'preflight-trace.txt')
    trace=json.loads((OUT/'preflight-trace.txt').read_text().splitlines()[0]);assert trace['records']==1048576 and trace['active_micro_rows']>524288
    (OUT/'preflight-trace.json').write_text(json.dumps(trace,indent=2)+'\n')
    # Independent scalar Fibonacci answer from committed calibrated iterations.
    rows=[x.split(',') for x in (SRC/'guests/scale/calib.csv').read_text().splitlines() if x.startswith('fibonacci-scale,20,')]
    iterations=int(rows[-1][2]);seed=(OUT/'input.bin').read_bytes();x=int.from_bytes(seed[8:16],'little');y=int.from_bytes(seed[16:24],'little')
    for _ in range(iterations):x,y=y,(x+y)&((1<<64)-1)
    assert x.to_bytes(8,'little').hex()==trace['output']
    frozen=OUT/'frozen-bin';frozen.mkdir(exist_ok=False)
    for name in ['magnetar-prove','magnetar-verify','magnetar-preprocess']:shutil.copy2(bins/name,frozen/name);(frozen/name).chmod(0o555)
    names=subprocess.check_output(['git','ls-files','-z','crates','vendor','.cargo','Cargo.toml','Cargo.lock','guests'],cwd=SRC).decode().split('\0')
    compiler=Path(subprocess.check_output(['rustup','which','rustc'],env=ENV,text=True).strip())
    freeze={'source_commit':SOURCE,'crates_tree':TREE,'source_files':{n:sha(SRC/n) for n in names if n and (SRC/n).is_file()},
            'frozen_binaries':{p.name:sha(p) for p in frozen.iterdir()},'compiler_sha256':sha(compiler),'rustc_vv':subprocess.check_output(['rustc','-Vv'],env=ENV,text=True),
            'probe':{'source_sha256':sha(SRC/'artifacts/root-j/release-profile/trace_receipt.rs'),'binary_sha256':sha(tools/'trace-receipt')},
            'controls':{'source_sha256':sha(ROOT/'benches/prover-profile/joint_profile_controls.rs'),'binary_sha256':sha(tools/'joint-controls')},
            'root_binary_sha256':identity['binary_hashes'],'root_binary_match':sha(frozen/'magnetar-prove')==identity['binary_hashes']['magnetar-prove'],
            'input_sha256':sha(OUT/'input.bin'),'input_hex':rootpublic['input'],'E20_program_sha256':sha(SRC/'guests/scale/bin/fibonacci-scale.e20.elf'),
            'protocol':'totalpcs-v5','workers':{'MAGNETAR_THREADS':8,'RAYON_NUM_THREADS':8},'requested_cycles':1048576,
            'independent_fibonacci_iterations':iterations,'preflight_trace':trace,'build_argv':['env','-u','RUSTC_WRAPPER','cargo','build','--release','--offline','--locked'],
            'root_binary_recovery':'Rootd76 bytes absent from committed evidence; reproduced clean Rust1.90 release and froze actual binaries. Differing hashes are not root executable identity.',
            'selfcheck':'full PASS14 FAIL0 SKIP0; earlier guard125 is historical only','security':'established0 target120; all inherited required gaps/c309bb08b9af remain OPEN'}
    (OUT/'freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
    print('JOINT_V5_E20_READY_FROZEN',flush=True)
def run():
    f=read(OUT/'freeze.json')
    for n,h in f['frozen_binaries'].items():assert sha(OUT/'frozen-bin'/n)==h
    assert sha(OUT/'tools/trace-receipt')==f['probe']['binary_sha256']
    argv=[sys.executable,SRC/'benches/prover-profile/quick_release.py','--program',SRC/'guests/scale/bin/fibonacci-scale.e20.elf','--input',OUT/'input.bin','--out',OUT/'e20','--bin-dir',OUT/'frozen-bin','--probe',OUT/'tools/trace-receipt','--freeze',OUT/'freeze.json','--cycles','1048576','--protocol','totalpcs-v5']
    # Creation is atomic and forbids another genuine-profile launch on resume.
    with (OUT/'once-launch.json').open('x') as file:json.dump({'status':'LAUNCH_AUTHORIZATION_CONSUMED','argv':[str(x) for x in argv],'source':SOURCE,'prover_sha256':f['frozen_binaries']['magnetar-prove'],'start_unix':time.time(),'owner_sandbox':'sandbox-cebb62e1d5cb','host':os.uname().nodename},file,indent=2)
    command(argv,'profile-controller.log')
    finalize()
def finalize():
    f=read(OUT/'freeze.json');dest=OUT/'e20';final=read(dest/'native/final.json');assert final['complete'] and final['exit_code']==0
    stages=read(dest/'stages.json');assert stages['protocol']=='totalpcs-v5' and stages['trace']['records']==1048576
    controls(dest,OUT/'frozen-bin')
    assert read(dest/'public.json')['output']==f['preflight_trace']['output']
    for n,h in f['frozen_binaries'].items():assert sha(OUT/'frozen-bin'/n)==h
    receipt={'status':'JOINT_V5_EXACT_E20_HONEST_DIAGNOSTIC_COMPLETE','source':SOURCE,'crates_tree':TREE,'prover_sha256':f['frozen_binaries']['magnetar-prove'],
             'root_prover_same_bytes':f['root_binary_match'],'wall_s':final['elapsed_s'],'cpu_s':final['cpu_s'],'kernel_peak_RSS_KiB':final['rss_kib_lifetime_peak'],
             'proof_bytes':(dest/'proof.bin').stat().st_size,'proof_sha256':sha(dest/'proof.bin'),'VK_bytes':(dest/'vk.bin').stat().st_size,
             'trace':f['preflight_trace'],'protocol':'totalpcs-v5','selfcheck':'14PASS/0FAIL/0SKIP','native_controls':'honest; proof/request/output/sourceG/sourceROM/sourceRAM0/shared-terminal reject',
             'scope':'single diagnostic; sampled stage CPU/RSS/arrival caveats;0 established bits target120; no hardware-normalized speedup'}
    (OUT/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print('JOINT_V5_EXACT_E20_HONEST_DIAGNOSTIC_COMPLETE',flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['prepare','run','finalize']);a=p.parse_args()
    {'prepare':prepare,'run':run,'finalize':finalize}[a.action]()
