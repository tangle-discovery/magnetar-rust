#!/usr/bin/env python3
"""Strict production CLI rejection of two over-budget real workloads."""
import hashlib
import json
from pathlib import Path
import platform
import subprocess

ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).parent
out=HERE/'cli-budget'
out.mkdir(exist_ok=False)
seed=bytes.fromhex(json.loads((HERE/'seeds.json').read_text())['fresh-order-0'])
(out/'seed.bin').write_bytes(seed)
rows=[]
for name in ['keccak-f1600','sha256-merkle-path']:
    elf=ROOT/'guests'/(name+'.elf')
    for kind,argv in [
        ('preprocess',[str(ROOT/'target/release/magnetar-preprocess'),'--program',str(elf),'--vk',str(out/(name+'.vk'))]),
        ('prove4096',[str(ROOT/'target/release/magnetar-prove'),'--program',str(elf),'--input',str(out/'seed.bin'),'--cycles','4096','--proof',str(out/(name+'.proof')),'--public',str(out/(name+'.json'))])]:
        p=subprocess.run(argv,text=True,capture_output=True)
        rows.append(dict(guest=name,kind=kind,argv=argv,exit=p.returncode,stdout=p.stdout,stderr=p.stderr,
                         elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest()))
        if kind=='preprocess':
            assert p.returncode==0 and (out/(name+'.vk')).stat().st_size<=4096
        else:
            assert p.returncode!=0 and not (out/(name+'.proof')).exists()
report=dict(host=platform.node(),seed_hex=seed.hex(),rows=rows,
            source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            binary_sha256={n:hashlib.sha256((ROOT/'target/release'/n).read_bytes()).hexdigest() for n in ['magnetar-preprocess','magnetar-prove']})
(out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
print('CLI_BUDGET_REJECTION_PASS: both real guests refuse4096; budget requirement remains FAIL')
