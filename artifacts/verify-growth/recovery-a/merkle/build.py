#!/usr/bin/env python3
"""Compile exact source snapshots with pinned Rust; retain build argv/logs."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
env = dict(os.environ, PATH='/home/agent/.cargo/bin:'+os.environ['PATH'])
env.pop('RUSTC_WRAPPER', None)
rows = []
def run(argv):
    p = subprocess.run(list(map(str,argv)), cwd=ROOT, env=env, text=True, capture_output=True)
    rows.append(dict(argv=list(map(str,argv)),exit_code=p.returncode,stdout=p.stdout,stderr=p.stderr))
    (HERE/'build-receipt.json').write_text(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        rows=rows,scope='artifact builds; not benchmark results'),indent=2)+'\n')
    if p.returncode:
        raise SystemExit(p.stderr)
    return p.stdout

run(['rustc','--version','--verbose'])
run(['rustc','--edition','2021','-O','-C','panic=abort','-C','strip=symbols',HERE/'native-run.rs',
     '--extern','mvm=target/release/libmvm.rlib','-L','dependency=target/release/deps','-o',HERE/'native-run'])
for name in (sys.argv[1:] or ['inherited','shared','shared-pair']):
    out=HERE/name
    run(['rustc','--edition','2021','-C','opt-level=3',
        '-C','target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb',
        '-C','panic=abort','-C','code-model=small','--target','riscv64imac-unknown-none-elf',
        '-C','link-arg=-T'+str(ROOT/'guests/link.ld'),'-C','link-arg=--build-id=none',
        out/'main.rs','-o',out/'raw.elf'])
    run([ROOT/'target/release/normalize',out/'raw.elf',out/'built.elf'])
    print(name, hashlib.sha256((out/'built.elf').read_bytes()).hexdigest(),flush=True)
print('MERKLE_BUILD_PASS')
