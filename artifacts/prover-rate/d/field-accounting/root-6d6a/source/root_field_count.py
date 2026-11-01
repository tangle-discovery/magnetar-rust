#!/usr/bin/env python3
"""Count only: reuse root6d6a's frozen release timing, never launch release prove."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting/root-6d6a'
CHECKOUT=ROOT.parent/'rate-count-root'
TARGET=ROOT.parent/'rate-count-root-target'
PRODUCTION='6d6a5c584ee55bc582b336858ce01c70f4e126e7'
ENV=dict(os.environ,PATH='/opt/cache/cargo/bin:'+os.environ['PATH'],MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
ENV.pop('RUSTC_WRAPPER',None)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def command(argv,log,cwd=CHECKOUT,env=ENV,expected=0):
    argv=[str(x) for x in argv]
    with (OUT/log).open('w') as f:p=subprocess.run(argv,cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
    row={'argv':argv,'cwd':str(cwd),'exit_code':p.returncode,'expected_exit':expected,'log':str(log)}
    with (OUT/'commands.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
    assert p.returncode==expected,row

def main():
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()==PRODUCTION
    identity=read(OUT/'root-timing/identity.json')
    assert identity['source']==PRODUCTION
    tree=subprocess.check_output(['git','rev-parse','HEAD:crates'],cwd=CHECKOUT,text=True).strip()
    assert identity['crates_tree']==tree
    assert sha(OUT/'program.elf')==identity['elf_sha256'] and sha(OUT/'seed.bin')==identity['input_sha256']
    binary=OUT/'frozen-count-bin/magnetar-prove';binary.parent.mkdir(exist_ok=False)
    shutil.copy2(TARGET/'release/magnetar-prove',binary);binary.chmod(0o555)
    compiler=Path(subprocess.check_output(['rustup','which','rustc'],env=ENV,text=True).strip())
    freeze={'production_source':PRODUCTION,'production_crates_tree':tree,
            'elf_sha256':sha(OUT/'program.elf'),'input_sha256':sha(OUT/'seed.bin'),
            'requested_cycles':65536,'instrumented_binary_sha256':sha(binary),
            'compiler_sha256':sha(compiler),'rustc_vv':subprocess.check_output(['rustc','-Vv'],env=ENV,text=True),
            'worker_count':{'MAGNETAR_THREADS':8,'RAYON_NUM_THREADS':8},
            'overlay':read(OUT/'overlay.json'),
            'counter_sha256':sha(CHECKOUT/'crates/mfield/src/field_counter.rs'),
            'diagnostic_lock_sha256':sha(CHECKOUT/'Cargo.lock'),
            'build_argv':['env','-u','RUSTC_WRAPPER','cargo','build','--release','--offline','--locked','--features','mprove/field-accounting'],
            'timing_receipt':'root-timing/stages.json','timing_scope':'separate-instrumented-run',
            'source_files':{str(p.relative_to(CHECKOUT)):sha(p) for p in (CHECKOUT/'crates').rglob('*.rs')},
            'semantics':'counted source paths; no measured instruction retirement or hardware normalization'}
    (OUT/'count-freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
    command([OUT/'root-frozen-bin/magnetar-preprocess','--program',OUT/'program.elf','--vk',OUT/'vk.bin'],'preprocess.log')
    argv=[sys.executable,ROOT/'benches/prover-profile/native-j.py','--out',OUT/'native',
          '--identity',OUT/'program.elf','--identity',OUT/'seed.bin','--identity',OUT/'count-freeze.json',
          '--',binary,'--program',OUT/'program.elf','--input',OUT/'seed.bin','--cycles','65536',
          '--proof',OUT/'proof.bin','--public',OUT/'public.json']
    command(argv,'count.log',env=dict(ENV,MAGNETAR_TIMING='1',MAGNETAR_RSS='1',MAGNETAR_FIELD_COUNTS=str(OUT/'counts.jsonl')))
    assert sha(binary)==freeze['instrumented_binary_sha256']
    verify=OUT/'verify-inputs';verify.mkdir()
    for name in ['proof.bin','public.json','vk.bin']:shutil.copy2(OUT/name,verify/name)
    public=read(OUT/'public.json');assert public['input']==(OUT/'seed.bin').read_bytes().hex()
    assert public['output']==read(OUT/'root-timing/trace.json')['output']
    base=[OUT/'root-frozen-bin/magnetar-verify','--vk','vk.bin','--cycles','65536','--proof','proof.bin','--public','public.json']
    command(base,'honest.log',cwd=verify)
    altered=bytearray((verify/'proof.bin').read_bytes());altered[len(altered)//2]^=1
    (verify/'changed-proof.bin').write_bytes(altered);cmd=base.copy();cmd[cmd.index('proof.bin')]='changed-proof.bin'
    command(cmd,'changed-proof.log',cwd=verify,expected=1)
    output=bytearray.fromhex(public['output']);output[0]^=1;public['output']=output.hex()
    (verify/'changed-public.json').write_text(json.dumps(public));cmd=base.copy();cmd[-1]='changed-public.json'
    command(cmd,'changed-public.log',cwd=verify,expected=1)
    cmd=base.copy();cmd[cmd.index('65536')]='65535';command(cmd,'changed-request.log',cwd=verify,expected=1)
    command([sys.executable,ROOT/'benches/prover-profile/field_export.py','--snapshots',OUT/'counts.jsonl',
             '--count-freeze',OUT/'count-freeze.json','--timing-stages',OUT/'root-timing/stages.json',
             '--timing-identity',OUT/'root-timing/identity.json','--out',OUT/'counts-root-schema.json'],'export.log')
    command([sys.executable,OUT/'core_costs.py',OUT/'root-timing/stages.json',
             '--counts',OUT/'counts-root-schema.json','--out',OUT/'core-costs-with-counts.json'],'core-costs.log')
    final=read(OUT/'native/final.json');assert final['complete'] is True and final['exit_code']==0
    receipt={'status':'ROOT_E16_COUNT_SCHEMA_AND_NATIVE_CONTROLS_PASS','production_source':PRODUCTION,
             'production_crates_tree':tree,'proof_bytes':(OUT/'proof.bin').stat().st_size,'proof_sha256':sha(OUT/'proof.bin'),
             'vk_bytes':(OUT/'vk.bin').stat().st_size,'count_freeze_sha256':sha(OUT/'count-freeze.json'),
             'snapshots_sha256':sha(OUT/'counts.jsonl'),'root_counts_sha256':sha(OUT/'counts-root-schema.json'),
             'instrumented_native':final,'timing':'root-timing/stages.json reused, no new release prove',
             'scope':'0 established full-system bits; target120; inherited required claims remain OPEN'}
    (OUT/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('ROOT_E16_COUNT_SCHEMA_AND_NATIVE_CONTROLS_PASS')

if __name__=='__main__':main()
