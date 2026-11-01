#!/usr/bin/env python3
"""Freeze and run exact current-source e16 diagnostics, with no e20 launch."""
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
OUT=ROOT/'artifacts/prover-rate/d/field-accounting'
SOURCE='e928eeb78f175168a0f96ca89fbf824ccdee9c03'
WORKSPACE=ROOT.parent
RELEASE=WORKSPACE/'rate-release'
COUNT=WORKSPACE/'rate-count-complete'
RELEASE_TARGET=WORKSPACE/'rate-release-target'
COUNT_TARGET=WORKSPACE/'rate-count-complete-target'
ENV=dict(os.environ, PATH='/opt/cache/cargo/bin:'+os.environ['PATH'],MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
ENV.pop('RUSTC_WRAPPER',None)

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def cmd(argv,log,cwd=RELEASE,env=ENV,expect=0):
    argv=[str(x) for x in argv]
    t=time.time()
    with (OUT/log).open('w') as f:
        run=subprocess.run(argv,cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
    row={'argv':argv,'cwd':str(cwd),'log':str(log),'exit_code':run.returncode,'start_unix':t,'end_unix':time.time()}
    with (OUT/'commands.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
    print(json.dumps(row),flush=True)
    assert run.returncode==expect, row
    return row

def freeze():
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=RELEASE,text=True).strip()==SOURCE
    assert not subprocess.check_output(['git','diff','--','crates','vendor','Cargo.toml','Cargo.lock','.cargo','guests'],cwd=RELEASE)
    bins=OUT/'release-bin';bins.mkdir()
    for name in ['magnetar-prove','magnetar-verify','magnetar-preprocess']:
        shutil.copy2(RELEASE_TARGET/'release'/name,bins/name);(bins/name).chmod(0o555)
    cb=OUT/'count-bin';cb.mkdir()
    shutil.copy2(COUNT_TARGET/'release/magnetar-prove',cb/'magnetar-prove');(cb/'magnetar-prove').chmod(0o555)
    probe=RELEASE/'artifacts/root-j/release-profile/trace_receipt.rs'
    argv=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(RELEASE_TARGET/'release/deps')]
    for name in ['mprove','mvm','mpcs']:
        argv+=['--extern',name+'='+str(RELEASE_TARGET/('release/lib'+name+'.rlib'))]
    cmd(argv+[probe,'-o',bins/'trace-receipt'],'probe-build.log')
    (bins/'trace-receipt').chmod(0o555)
    shutil.copy2(RELEASE/'guests/scale/bin/fibonacci-scale.e16.elf',OUT/'program.elf')
    (OUT/'seed.bin').write_bytes(bytes.fromhex('cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2'))
    compiler=subprocess.check_output(['rustup','which','rustc'],env=ENV,text=True).strip()
    names=subprocess.check_output(['git','ls-files','-z','crates','vendor','.cargo','Cargo.toml','Cargo.lock','guests'],cwd=RELEASE).decode().split('\0')
    freeze={'source_commit':SOURCE,'crates_tree':subprocess.check_output(['git','rev-parse','HEAD:crates'],cwd=RELEASE,text=True).strip(),
            'source_hashes':{n:sha(RELEASE/n) for n in names if n and (RELEASE/n).is_file()},
            'compiler':{'path':compiler,'sha256':sha(compiler),'vv':subprocess.check_output(['rustc','-Vv'],env=ENV,text=True)},
            'cargo':subprocess.check_output(['cargo','-V'],env=ENV,text=True),
            'build_command':['env','-u','RUSTC_WRAPPER','cargo','build','--release','--offline','--locked'],
            'release_binaries':{p.name:sha(p) for p in bins.iterdir()},'count_binary':sha(cb/'magnetar-prove'),
            'program_sha256':sha(OUT/'program.elf'),'seed_hex':(OUT/'seed.bin').read_bytes().hex(),'seed_sha256':sha(OUT/'seed.bin'),
            'workers':{'MAGNETAR_THREADS':8,'RAYON_NUM_THREADS':8},'requested_cycles':65536,
            'count_overlay':json.loads((OUT/'overlay.json').read_text()),
            'production_diff_from_repaired':(OUT/'source-diff-from-repaired.patch').read_text(),
            'security':'0 established full-system bits, target120; required claims and c309bb08b9af OPEN'}
    (OUT/'freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
    cmd([bins/'trace-receipt',OUT/'program.elf',OUT/'seed.bin','65536'],'trace-work.txt')
    trace=json.loads((OUT/'trace-work.txt').read_text().splitlines()[0])
    assert trace['records']==65536 and trace['log_t']==16 and trace['active_fraction']>0.5
    (OUT/'trace.json').write_text(json.dumps(trace,indent=2)+'\n')
    cmd([bins/'magnetar-preprocess','--program',OUT/'program.elf','--vk',OUT/'vk.bin'],'preprocess.log')
    print('QUICK_E16_FROZEN',flush=True)

def check_frozen():
    freeze=json.loads((OUT/'freeze.json').read_text())
    for k,v in freeze['release_binaries'].items():assert sha(OUT/'release-bin'/k)==v
    assert sha(OUT/'count-bin/magnetar-prove')==freeze['count_binary']
    assert sha(OUT/'program.elf')==freeze['program_sha256']
    assert sha(OUT/'seed.bin')==freeze['seed_sha256']
    if (OUT/'freeze-count-complete.json').exists():
        assert sha(OUT/'count-complete-bin/magnetar-prove')==json.loads((OUT/'freeze-count-complete.json').read_text())['binary_sha256']
    return freeze

def freeze_complete():
    dest=OUT/'count-complete-bin';dest.mkdir()
    shutil.copy2(COUNT_TARGET/'release/magnetar-prove',dest/'magnetar-prove')
    (dest/'magnetar-prove').chmod(0o555)
    receipt={'source_commit':SOURCE,'binary_sha256':sha(dest/'magnetar-prove'),
             'count_overlay':json.loads((OUT/'overlay-complete.json').read_text()),
             'counter_sha256':sha(COUNT/'crates/mfield/src/field_counter.rs'),
             'lock_sha256':sha(COUNT/'Cargo.lock'),
             'source_files':{str(p.relative_to(COUNT)):sha(p) for p in (COUNT/'crates').rglob('*.rs')},
             'compiler':json.loads((OUT/'freeze.json').read_text())['compiler'],
             'build_command':['env','-u','RUSTC_WRAPPER','cargo','build','--release','--offline','--locked','--features','mprove/field-accounting']}
    (OUT/'freeze-count-complete.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('COMPLETE_FIELD_COUNT_BINARY_FROZEN')

def run(mode):
    check_frozen()
    dest=OUT/mode;dest.mkdir()
    env=dict(ENV,MAGNETAR_TIMING='1',MAGNETAR_RSS='1')
    binary=OUT/('count-complete-bin' if mode=='count-complete' else ('count-bin' if mode=='count' else 'release-bin'))/'magnetar-prove'
    if mode.startswith('count'):env['MAGNETAR_FIELD_COUNTS']=str(dest/'counts.jsonl')
    argv=[sys.executable,ROOT/'benches/prover-profile/native-j.py','--out',dest/'native','--identity',OUT/'program.elf','--identity',OUT/'seed.bin','--identity',OUT/'freeze.json','--',binary,'--program',OUT/'program.elf','--input',OUT/'seed.bin','--cycles','65536','--proof',dest/'proof.bin','--public',dest/'public.json']
    cmd(argv,str(Path(mode)/'collector.log'),env=env)
    # Exact output and rejection controls apply to this receipt, not a new proof.
    verify=dest/'verify-inputs';verify.mkdir()
    for n in ['proof.bin','public.json']:shutil.copy2(dest/n,verify/n)
    shutil.copy2(OUT/'vk.bin',verify/'vk.bin')
    verify_bin=OUT/'release-bin/magnetar-verify'
    base=[verify_bin,'--vk','vk.bin','--cycles','65536','--proof','proof.bin','--public','public.json']
    checks=[]
    checks.append(cmd(base,str(Path(mode)/'honest.log'),cwd=verify))
    raw=bytearray((verify/'proof.bin').read_bytes());raw[len(raw)//2]^=1
    (verify/'changed-proof.bin').write_bytes(raw)
    bad=base.copy();bad[bad.index('proof.bin')]='changed-proof.bin'
    checks.append(cmd(bad,str(Path(mode)/'changed-proof.log'),cwd=verify,expect=1))
    public=json.loads((verify/'public.json').read_text());out=bytearray.fromhex(public['output']);out[0]^=1;public['output']=out.hex()
    (verify/'changed-public.json').write_text(json.dumps(public))
    bad=base.copy();bad[-1]='changed-public.json'
    checks.append(cmd(bad,str(Path(mode)/'changed-public.log'),cwd=verify,expect=1))
    bad=base.copy();bad[bad.index('65536')]='65537'
    checks.append(cmd(bad,str(Path(mode)/'changed-request.log'),cwd=verify,expect=1))
    assert json.loads((verify/'public.json').read_text())['output']==json.loads((OUT/'trace.json').read_text())['output']
    final=json.loads((dest/'native/final.json').read_text());assert final['complete'] and final['exit_code']==0
    receipt={'status':'EXACT_RECEIPT_HONEST_AND_THREE_REJECTIONS_PASS','source':SOURCE,'mode':mode,'checks':checks,'proof_bytes':(dest/'proof.bin').stat().st_size,'proof_sha256':sha(dest/'proof.bin'),'public_sha256':sha(dest/'public.json'),'vk_bytes':(OUT/'vk.bin').stat().st_size,'native':final,'timing_scope':'clean release diagnostic' if mode=='release' else 'instrumented; NOT release speed','verifier_scope':'working directory without program; not an OS denial jail'}
    (dest/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');check_frozen()
    print('QUICK_E16_EXACT_RECEIPT_PASS '+mode,flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['freeze','freeze-count-complete','release','count','count-complete'])
    a=p.parse_args()
    if a.action=='freeze':freeze()
    elif a.action=='freeze-count-complete':freeze_complete()
    else:run(a.action)
