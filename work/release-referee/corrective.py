#!/usr/bin/env python3
"""Independent native corrective audit. No full-security verdict is inferred."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import run as retained

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE / 'corrective'
retained.OUT = OUT
retained.ENV.update(CARGO_HOME='/home/agent/.cargo', RUSTUP_HOME='/home/agent/.rustup')

def dump(path, data):
    retained.dump(path, data)

def run(name, argv, cwd=ROOT, jail=None):
    return retained.run(name, argv, cwd, jail)

def build():
    dump(OUT/'hardware.json', dict(utc=retained.datetime.datetime.now(retained.datetime.timezone.utc).isoformat(),
         uname=platform.uname()._asdict(), affinity=sorted(os.sched_getaffinity(0)),
         cpuinfo=Path('/proc/cpuinfo').read_text(), memory_max=Path('/sys/fs/cgroup/memory.max').read_text(),
         cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text(), monetary_cost='UNKNOWN',
         declared_profile='gpt-6.1-sol/xhigh/subscription per assignment; effective billing receipt unavailable'))
    run('rustc', ['rustc','-Vv'])
    for name, argv in [('build',['cargo','build','--release','--offline','--locked']),
                       ('test',['cargo','test','--release','--offline','--locked']),
                       ('cycle-check',['python3','scripts/check-cycle-budget.py']),
                       ('precommit-check',['python3','work/prover-rate/check_precommit.py','--out','work/release-referee/precommit-check'])]:
        result=run(name,argv)
        if result['exit_code'] != 0: raise RuntimeError(f'{name}: exit {result["exit_code"]}')
    shutil.copytree(ROOT/'work/root-cycle-budget/check',OUT/'cycle-check',dirs_exist_ok=True)
    shutil.copytree(HERE/'precommit-check',OUT/'precommit-check',dirs_exist_ok=True)
    dump(OUT/'source.json',dict(source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
         recovered='de9857e6fa1f4b34bfd35abde846203656aca7f3',
         requested_patch='6e3ea4129cf2b6c5c037c99265e30b54dd7badf6',
         source_hashes={p:retained.sha(ROOT/p) for p in ['crates/mprove/src/c3.rs','crates/mprove/src/pcs.rs',
          'crates/mprove/src/memwire.rs','crates/mprove/src/protocol3.rs','crates/mprove/src/bin/magnetar-verify.rs',
          'crates/mhash/src/transcript.rs','Cargo.lock','gaps.json','CHECK-DISPUTE.md']},
         binaries={n:retained.sha(ROOT/'target/release'/n) for n in ['magnetar-prove','magnetar-verify','magnetar-preprocess']},
         scope='Native corrective behavior only; full FS/F256/RAM repair and 120-bit security UNKNOWN'))

def probes():
    bins=ROOT/'target/release'
    cell=OUT/'native'; cell.mkdir(parents=True,exist_ok=True)
    words=[retained.addi(10,0,42),retained.addi(11,0,1),retained.addi(17,0,3),0x73,
           retained.addi(10,0,0),retained.addi(17,0,93),retained.addi(0,0,0),0x73]
    program=cell/'eight.elf';program.write_bytes(retained.elf(words))
    other=cell/'other.elf';other.write_bytes(retained.elf([retained.addi(10,0,43)]+words[1:]))
    seed=cell/'seed.bin'
    if not seed.exists(): seed.write_bytes(os.urandom(32))
    for name,p in [('vk',program),('other-vk',other)]:
        assert run(f'native/{name}-preprocess',[bins/'magnetar-preprocess','--program',p,'--vk',cell/(name+'.bin')])['exit_code']==0
    for n in [0,1,7,8,9]:
        proof=cell/f'proof-{n}.bin';public=cell/f'public-{n}.json'
        proof.unlink(missing_ok=True);public.unlink(missing_ok=True)
        result=run(f'native/prove-{n}',[bins/'magnetar-prove','--program',program,'--input',seed,'--cycles',n,'--proof',proof,'--public',public])
        assert (result['exit_code']==0)==(n>=8)
        if n<8: assert not proof.exists() and not public.exists()
    wire=(cell/'proof-8.bin').read_bytes();public=json.loads((cell/'public-8.json').read_text())
    assert struct.unpack_from('<I',wire,12)[0]==8 and public['output']=='2a' and public['input']==seed.read_bytes().hex()
    assert wire==(cell/'proof-9.bin').read_bytes()
    jail=cell/'jail';jail.mkdir(exist_ok=True)
    for p,name in [(bins/'magnetar-verify','verify'),(cell/'proof-8.bin','proof.bin'),(cell/'public-8.json','public.json'),
                   (cell/'vk.bin','vk.bin'),(cell/'other-vk.bin','other-vk.bin')]: shutil.copy2(p,jail/name)
    forbidden=sorted(ROOT.rglob('*.elf'))
    assert program in forbidden and other in forbidden and ROOT/'guests/fibonacci.elf' in forbidden
    dump(OUT/'forbidden-programs.json',[str(p) for p in forbidden])
    outcomes=[]
    def verify(name,n=8,p='proof.bin',u='public.json',k='vk.bin',accept=False):
        result=run('native/'+name,[jail/'verify','--vk',k,'--cycles',n,'--proof',p,'--public',u],jail,(jail,forbidden))
        err=(OUT/('native/'+name+'.stderr')).read_text()
        assert err.count('LANDLOCK_DENIED_PROGRAM ')==len(forbidden)
        assert result['exit_code']==0 if accept else result['exit_code']>0 and 'panicked at' not in err
        outcomes.append(dict(name=name,accept=accept,exit_code=result['exit_code']))
    for n in [0,1,7,8,9,1048576,4294967295]: verify(f'verify-budget-{n}',n,accept=n>=8)
    pos=16;sections=[]
    while pos<len(wire):
        size=struct.unpack_from('<I',wire,pos)[0];pos+=4
        assert pos+size<=len(wire)
        sections.append((pos,size));pos+=size
    assert len(sections)==10
    variants={'changed-root':(sections[-1][0],None),'changed-vs':(sections[0][0]+12,None),
              'changed-retired-low':(12,1),'changed-retired-high':(12,9),'changed-log-t':(8,None)}
    for name,(offset,value) in variants.items():
        bad=bytearray(wire)
        if value is None: bad[offset]^=1
        else: struct.pack_into('<I',bad,offset,value)
        (jail/(name+'.bin')).write_bytes(bad);verify(name,n=1048576,p=name+'.bin')
    for name,bad in [('truncated',wire[:-1]),('appended',wire+b'\0')]:
        (jail/(name+'.bin')).write_bytes(bad);verify(name,p=name+'.bin')
    for field in ['program','input','output']:
        bad=dict(public);bad[field]=('0' if bad[field][0]!='0' else '1')+bad[field][1:]
        name='changed-'+field;(jail/(name+'.json')).write_text(json.dumps(bad));verify(name,u=name+'.json')
    bad=bytearray((jail/'vk.bin').read_bytes());bad[-1]^=1;(jail/'changed-vk.bin').write_bytes(bad)
    verify('changed-key',k='changed-vk.bin');verify('cross-key',k='other-vk.bin')
    cross=dict(public);cross['program']=retained.sha(other);(jail/'cross-public.json').write_text(json.dumps(cross))
    verify('cross-key-matched-identity',k='other-vk.bin',u='cross-public.json')
    old=HERE/'evidence/integration'
    for orig,name in [(old/'p-4096.bin','legacy-proof.bin'),(old/'vk.bin','legacy-vk.bin'),(old/'public-4096.json','legacy-public.json')]:
        shutil.copy2(orig,jail/name)
    verify('legacy-transcript-rejected',n=4096,p='legacy-proof.bin',u='legacy-public.json',k='legacy-vk.bin')
    dump(OUT/'native-summary.json',dict(source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
         outcomes=outcomes, forbidden_count=len(forbidden), proof_sha256=retained.sha(cell/'proof-8.bin'),
         proof_bytes=len(wire),key_bytes=(cell/'vk.bin').stat().st_size,oracle_retired=8,proof_retired=8,
         program_words=[f'{w:08x}' for w in words],seed_hex=seed.read_bytes().hex(),
         strict_budget='PASS',precommit_binding_scenarios='PASS',overall_security='UNKNOWN'))
    print(f'JAILED_CORRECTIVE_SCENARIOS_PASS {len(outcomes)} verifier scenarios; denied {len(forbidden)} ELF paths per run')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--phase',choices=['build','probes'],required=True)
    args=ap.parse_args();OUT.mkdir(parents=True,exist_ok=True)
    {'build':build,'probes':probes}[args.phase]()
