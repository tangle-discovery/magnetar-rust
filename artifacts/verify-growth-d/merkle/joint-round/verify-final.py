#!/usr/bin/env python3
"""Rerun fresh guest execution and program-denied proof controls from the packet."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import secrets
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'representation'))
from measure import ROOT, VM, expected, command, sha
from qemu_abi import elf, execute

ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
guest=HERE/'metadata-fold/candidate.elf'
assert sha(guest)=='214a2c574f9910832b6756192f5fcae9593cc2316d00324bcd93df2b36860b50'
_,entry,segs=elf(guest);rows=[]
for direction in range(4):
    seed=bytearray(secrets.token_bytes(32));seed[0]=(seed[0]&252)|direction;seed=bytes(seed)
    vm=VM(segs,entry,max_cycles=32768);got=vm.run(seed).hex()
    native=command([ROOT/'target/release/rvrun',guest,seed.hex(),'--cycles','32768'])
    strict=command([ROOT/'target/release/rvrun',guest,seed.hex(),'--cycles','4096'])
    observed,calls=execute(guest,seed,out/f'qemu-{direction}.jsonl')
    assert got==expected(seed)==native['stdout'].strip()==observed.hex()
    assert native['exit']==0 and strict['exit']!=0
    assert int(re.search(r'cycles: (\d+)',native['stderr'])[1])==vm.cycles
    assert vm.cycles==16690+2*(direction&1) and vm.halted
    rows.append({'direction':direction,'seed_hex':seed.hex(),'expected':got,'retired':vm.cycles,'native':native,'strict4096':strict,'qemu_ecalls':calls})
boundary=json.loads((HERE/'fold-boundary-qemu/receipt.json').read_text())
assert boundary['elf_sha256']==sha(guest) and len(boundary['rows'])==278
for row in boundary['rows']:
    assert row['expected']==expected(bytes.fromhex(row['seed_hex']))==row['python_output']==row['qemu_output']==row['native']['stdout'].strip()
    assert row['retired'] in (16690,16692) and row['halted'] and not row['strict4096fit']
proof=json.loads((HERE/'fold-proofs/receipt.json').read_text())
assert proof['rows']['after']['elf_sha256']==sha(guest)
for label in ['before','after']:
    p=HERE/'fold-proofs'/label/'proof.bin'
    assert sha(p)==proof['rows'][label]['proof_sha256'] and p.stat().st_size==proof['rows'][label]['proof_bytes']
    assert not (p.parent/'strict-proof.bin').exists()
assert sha(ROOT/'target/release/magnetar-verify')==proof['binaries']['magnetar-verify']
landlock=command(['python3',HERE/'landlock-controls.py','--pair',HERE/'fold-proofs','--before',HERE/'batch-inline/candidate.elf','--after',guest,'--out',out/'landlock'])
assert landlock['exit']==0 and 'MERKLE_LANDLOCK_CONTROLS_PASS' in landlock['stdout']
report={'status':'MERKLE_JOINT_FINAL_PARTIAL_PASS','literal':'Merkle retired=16690-16692; strict4096fit=FAIL; universal_feasibility=UNKNOWN','elf_sha256':sha(guest),'fresh_rows':rows,'checked_qemu_boundary_rows':278,'landlock':landlock,'scope':'fresh output/retired execution and delivered proof controls; no universal SHA circuit lower bound or full-system soundness claim'}
(out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
print(report['status']+' '+report['literal'])
