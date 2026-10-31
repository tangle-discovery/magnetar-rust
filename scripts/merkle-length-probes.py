#!/usr/bin/env python3
"""Bounded address-space probes for inherited PCS wrapper length fields."""
import importlib.util
import json
import resource
import struct
import subprocess
import sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('anatomy',root/'scripts/merkle-anatomy.py')
anatomy=importlib.util.module_from_spec(spec);spec.loader.exec_module(anatomy)
work=Path(sys.argv[1]).resolve();case=work/'e12';proof=(case/'proof.bin').read_bytes();r=anatomy.analyze(proof)
mos=r['sections'][-1]['start'];g=r['openings']['G'];rom_base=g['end']+4
bases={'G':0,'ROM':rom_base,'RAM0':rom_base+anatomy.u32(proof,mos+g['end'])}
limit=512*1024**2

def limited():
    resource.setrlimit(resource.RLIMIT_AS,(limit,limit))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))

rows=[]
for name in ['honest','G','ROM','RAM0']:
    path=case/'proof.bin';offset=None
    if name!='honest':
        o=r['openings'][name];offset=mos+bases[name]+32*o['wrapper_log']+32+(32 if name=='G' else 0)
        bad=bytearray(proof);struct.pack_into('<I',bad,offset,0xffffffff)
        path=work/'length-mutated.bin';path.write_bytes(bad)
    argv=[str(root/'target/release/magnetar-verify'),'--vk',str(case/'vk.bin'),'--cycles','4096','--proof',str(path),'--public',str(case/'public.json')]
    p=subprocess.run(argv,capture_output=True,text=True,preexec_fn=limited)
    rows.append({'opening':name,'offset':offset,'rlimit_as':limit,'exit':p.returncode,'stderr':p.stderr,'argv':argv})
    (work/'length-probes.json').write_text(json.dumps(rows,indent=2))
assert rows[0]['exit']==0
print(json.dumps(rows,indent=2))
print('LENGTH_PROBE_OBSERVED clean_rejects='+str(sum(x['exit']==1 for x in rows[1:]))+' signals='+str(sum(x['exit']<0 for x in rows[1:])))
