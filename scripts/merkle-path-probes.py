#!/usr/bin/env python3
"""Target the inherited G/ROM/RAM0 path digests; preserve native rejection receipts."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('anatomy',root/'scripts/merkle-anatomy.py')
anatomy=importlib.util.module_from_spec(spec)
spec.loader.exec_module(anatomy)
work=Path(sys.argv[1]).resolve()
case=work/'e12'
proof=(case/'proof.bin').read_bytes()
r=anatomy.analyze(proof)
mos=r['sections'][-1]['start']
g=r['openings']['G']
rom_base=g['end']+4
rom_len=anatomy.u32(proof,mos+g['end'])
bases={'G':0,'ROM':rom_base,'RAM0':rom_base+rom_len}
rows=[]
for name,o in r['openings'].items():
    path_start=mos+bases[name]+o['start']+o['root_bytes']+o['row_bytes']
    for label,offset in [('first',path_start),('last',path_start+o['path_bytes']-1),('mid',path_start+o['path_bytes']//2)]:
        bad=bytearray(proof);bad[offset]^=1
        mutated=work/'path-mutated.bin';mutated.write_bytes(bad)
        argv=[str(root/'target/release/magnetar-verify'),'--vk',str(case/'vk.bin'),
              '--cycles','4096','--proof',str(mutated),'--public',str(case/'public.json')]
        p=subprocess.run(argv,capture_output=True,text=True)
        rows.append({'opening':name,'probe':label,'offset':offset,'exit':p.returncode,
                     'argv':argv,'stderr':p.stderr})
        (work/'path-probes.json').write_text(json.dumps(rows,indent=2))
        assert p.returncode!=0,(name,label,offset)
print('NATIVE_PATH_DIGEST_REJECTIONS_OK 9/9')
