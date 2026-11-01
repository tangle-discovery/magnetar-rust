#!/usr/bin/env python3
"""Exact recovery-lead rvrun repair as a standalone rejection instrument."""
from pathlib import Path
import hashlib
import json
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
rows=[]
for measured in json.loads((HERE/'matrix-partial/receipt.json').read_text())['rows']:
    if measured['route'] not in ['inherited','partial-shared']:
        continue
    for ceiling in [measured['retired'],measured['retired']-1,4096]:
        argv=[str((HERE/'rvrun-fixed').relative_to(ROOT)),str((HERE/measured['route']/'built.elf').relative_to(ROOT)),
              measured['seed_hex'],'--cycles',str(ceiling)]
        p=subprocess.run(argv,cwd=ROOT,text=True,capture_output=True)
        row=dict(route=measured['route'],seed_label=measured['seed_label'],seed_hex=measured['seed_hex'],
            ceiling=ceiling,halt_n=measured['retired'],argv=argv,exit_code=p.returncode,stdout=p.stdout,stderr=p.stderr)
        if ceiling==measured['retired']:
            assert p.returncode==0 and p.stdout.strip()==measured['expected_root'],row
            assert p.stderr==f'cycles: {ceiling}\n',row
        else:
            assert p.returncode==1 and p.stdout=='',row
            assert p.stderr==f'rvrun: guest did not halt within {ceiling} instructions\n',row
        rows.append(row)
report=dict(source='eafbdcf:guests/tools/normalize/src/bin/rvrun.rs',
    compile_argv=['rustc','--edition','2021','-O','-C','panic=abort','-C','strip=symbols',
        str((HERE/'rvrun-fixed.rs').relative_to(ROOT)),'--extern','normalize=target/release/libnormalize.rlib',
        '-L','dependency=target/release/deps','-o',str((HERE/'rvrun-fixed').relative_to(ROOT))],
    hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in
        [HERE/'rvrun-fixed.rs',HERE/'rvrun-fixed',ROOT/'target/release/libnormalize.rlib',Path(__file__)]},
    rows=rows,pass_all=True,scope='helper CLI rejection diagnostics; production helper not modified')
(HERE/'cli-boundaries-receipt.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'MERKLE_CLI_BOUNDARIES_PASS cases={len(rows)} rejects={sum(r["exit_code"]==1 for r in rows)}')
