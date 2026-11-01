#!/usr/bin/env python3
"""Verify a decoded capsule and replay its honest/modified native proof controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def main():
    p=argparse.ArgumentParser()
    p.add_argument('capsule',type=Path)
    p.add_argument('--verify-only',action='store_true')
    a=p.parse_args();root=a.capsule.resolve()
    manifest=json.loads((root/'manifest.json').read_text())
    for name,spec in manifest['files'].items():
        path=root/name
        assert path.is_relative_to(root) and path.is_file()
        data=path.read_bytes()
        assert len(data)==spec['bytes'] and hashlib.sha256(data).hexdigest()==spec['sha256'],name
    if not a.verify_only:
        records=[]
        bins=root/'native'
        for name in ['magnetar-verify']:
            assert (bins/name).read_bytes().startswith(b'\x7fELF')
        paired=root/'evidence/recovery/e20/proof.bin'
        folders=[root/'evidence/recovery'/f'e{k}' for k in [12,20]] if paired.exists() else [root/'evidence/bounded-v2'/f'e{k}' for k in [12,14]]
        work=root/'replay';work.mkdir(exist_ok=False)
        for folder in folders:
            k=int(folder.name[1:]);raw=bytearray((folder/'proof.bin').read_bytes());raw[len(raw)//2]^=1
            changed=work/(folder.name+'-modified.bin');changed.write_bytes(raw)
            for name,proof,expected in [('honest',folder/'proof.bin',0),('modified',changed,1)]:
                cmd=[str(bins/'magnetar-verify'),'--vk',str(folder/'vk.bin'),'--cycles',str(1<<k),'--proof',str(proof),'--public',str(folder/'public.json')]
                with (work/(folder.name+'-'+name+'.log')).open('w') as log:
                    start=time.monotonic();proc=subprocess.Popen(cmd,cwd=work,stdout=log,stderr=subprocess.STDOUT,env={**os.environ,'MAGNETAR_THREADS':'6'})
                    _,status,usage=os.wait4(proc.pid,0);proc.returncode=os.waitstatus_to_exitcode(status)
                assert proc.returncode==expected
                records.append({'argv':cmd,'exit':proc.returncode,'wall_s':time.monotonic()-start,'cpu_s':usage.ru_utime+usage.ru_stime,'peak_rss_bytes':usage.ru_maxrss*1024})
        (work/'receipt.json').write_text(json.dumps(records,indent=2)+'\n')
    print('CAPSULE_HASHES_AND_NATIVE_CONTROLS_PASS' if not a.verify_only else 'CAPSULE_HASHES_PASS')


if __name__=='__main__':main()
