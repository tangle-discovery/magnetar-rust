#!/usr/bin/env python3
"""Calibrate the full-output ruler, then measure the registered finite family."""
from pathlib import Path
import argparse, hashlib, json, re, secrets, sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from measure import ROOT, VM, expected, command, sha
from qemu_abi import elf, execute

ap=argparse.ArgumentParser()
ap.add_argument('--out',type=Path,required=True)
ap.add_argument('--arms',nargs='+',default=['control','xor1','xor2','xor3','xor4'])
ap.add_argument('--qemu',action='store_true')
ap.add_argument('--boundary',action='store_true')
ap.add_argument('--corrupt-arm',default='corrupt')
a=ap.parse_args(); a.out.mkdir(parents=True,exist_ok=False)
def run(path,seed,label,oracle=True):
    _,entry,segs=elf(path); vm=VM(segs,entry,max_cycles=32768)
    output=vm.run(seed).hex()
    native=command([ROOT/'target/release/rvrun',path,seed.hex(),'--cycles','32768'])
    strict=command([ROOT/'target/release/rvrun',path,seed.hex(),'--cycles','4096'])
    assert native['exit']==0 and native['stdout'].strip()==output
    assert int(re.search(r'cycles: (\d+)',native['stderr'])[1])==vm.cycles
    assert (strict['exit']==0)==(vm.cycles<=4096)
    row=dict(seed_hex=seed.hex(),label=label,retired=vm.cycles,output=output,expected=expected(seed),native=native,strict4096=strict)
    if oracle: assert output==row['expected']
    if a.qemu:
        q,c=execute(path,seed,a.out/f'{label}.qemu.jsonl')
        assert q.hex()==output; row['qemu_output']=q.hex();row['qemu_ecalls']=c
    return row
cal=[]
for d in range(4):
    s=bytearray(hashlib.sha256(b'merkle-runtime-differential-calibration').digest());s[0]=(s[0]&252)|d;s=bytes(s)
    good=run(HERE/'control/candidate.elf',s,f'cal-good-{d}')
    bad=run(HERE/a.corrupt_arm/'candidate.elf',s,f'cal-bad-{d}',False)
    assert bad['output']!=bad['expected']
    cal.append(dict(direction=d,good=good,bad=bad))
seeds={'zero':bytes(32),'ff':bytes([255])*32,'seq':bytes(range(32)),'alternating':bytes([0xaa,0x55])*16}
for d in range(4):
    s=bytearray(secrets.token_bytes(32));s[0]=(s[0]&252)|d;seeds[f'fresh-{d}']=bytes(s)
if a.boundary:
    for bit in range(256):
        s=(1<<bit).to_bytes(32,'little');seeds[f'one-bit-{bit}']=s
    for d in range(4):
        for v in [0x7fffffff,0x80000000,0xffffffff,0x00ffffff,0x01000000]:
            s=bytearray(v.to_bytes(4,'big')*8);s[0]=(s[0]&252)|d;seeds[f'carry-{d}-{v:x}']=bytes(s)
report=dict(scope='finite source-family only; no universal lower bound',source_commit=command(['git','rev-parse','HEAD'])['stdout'].strip(),
    crates_tree=command(['git','rev-parse','HEAD:crates'])['stdout'].strip(),
    domain=next(x for x in (ROOT/'crates/mprove/src/c3.rs').read_text().splitlines() if 'pub const C3_TRANSCRIPT:' in x),
    runner_sha256=sha(ROOT/'target/release/rvrun'),calibration=cal,arms={})
for arm in a.arms:
    path=HERE/arm/'candidate.elf'
    rows=[run(path,s,f'{arm}-{label}') for label,s in seeds.items()]
    cost=command(['python3',HERE.parent/'cost.py','--elf',path,'--raw',HERE/arm/'candidate.raw.elf','--out',a.out/f'{arm}-cost.json'])
    assert cost['exit']==0,cost
    report['arms'][arm]=dict(elf_sha256=sha(path),elf_bytes=path.stat().st_size,rows=rows,
        retired_min=min(r['retired'] for r in rows),retired_max=max(r['retired'] for r in rows),
        operations=json.loads((a.out/f'{arm}-cost.json').read_text())['operations'])
(a.out/'seeds.json').write_text(json.dumps({k:v.hex() for k,v in seeds.items()},indent=2)+'\n')
(a.out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
for arm,rows in report['arms'].items(): print(arm,rows['elf_sha256'],rows['retired_min'],rows['retired_max'],rows['operations'])
print('MERKLE_DIFFERENTIAL_FINITE_PASS strict4096fit=FAIL universal_feasibility=UNKNOWN')
