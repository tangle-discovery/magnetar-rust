#!/usr/bin/env python3
"""Compare every delivered ELF under QEMU with native interpreter and proofs."""
import json
import os
from capture import ARM, ART, REPO, run, save, sha
from qemu_abi import execute

def main():
    folder=ART/'qemu'; folder.mkdir(exist_ok=True)
    manifest=json.loads((REPO/'magnetar.json').read_text())
    seeds=[('fresh-native',(ART/'native/seed.bin').read_bytes()),('zero',bytes(32)),('ff',bytes([255])*32)]
    fresh=folder/'fresh-second.bin'
    if not fresh.exists(): fresh.write_bytes(os.urandom(32))
    seeds.append(('fresh-second',fresh.read_bytes()))
    rows=[]
    for label,seed in seeds:
        for name,relative in manifest['guests'].items():
            guest=REPO/relative
            try:
                out,r=execute(guest,seed,folder/f'{name}-{label}.json')
                cli,stdout,_=run(f'rv64-rvrun-{name}-{label}',[REPO/'target/release/rvrun',guest,seed.hex(),'--cycles','1000000'])
                expected=stdout.decode().strip()
                row={'guest':name,'seed_label':label,'seed_hex':seed.hex(),'qemu_output':out.hex(),
                     'interpreter_output':expected,'equal':cli['exit']==0 and expected==out.hex(),
                     'elf':sha(guest),'qemu_receipt':str((folder/f'{name}-{label}.json').relative_to(REPO)),
                     'claims':['reference-rv64i']}
            except Exception as e:
                row={'guest':name,'seed_label':label,'seed_hex':seed.hex(),'equal':False,'error':repr(e)}
            rows.append(row); save(folder/'matrix.json',rows)
            print(name,label,'MATCH' if row['equal'] else row.get('error','DIFFER'),flush=True)
    # Same new output-heavy ELF used by the fresh native CLI scenario.
    seed=seeds[0][1]; guest=ART/'native/fresh-output-heavy.elf'
    out,r=execute(guest,seed,folder/'fresh-output-heavy.json')
    native=json.loads((ART/'native/heavy.json').read_text())
    rows.append({'guest':'fresh-output-heavy','seed_hex':seed.hex(),'equal':out.hex()==native['output'],
                 'qemu_output':out.hex(),'native_public':native,'elf':sha(guest)})
    save(folder/'matrix.json',rows)
    good=sum(r['equal'] for r in rows)
    print(f'QEMU_MATRIX {good}/{len(rows)} MATCH')
    return 0 if good==len(rows) else 1

if __name__=='__main__': raise SystemExit(main())
