#!/usr/bin/env python3
"""Check saved e20 proof binding and fresh full-scale rejection probes."""
import importlib.util
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('anatomy_run',HERE/'rerun.py')
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
d=m.OUT/'fresh-e20'
b=m.ROOT/'target/release'
binding=json.loads((d/'binding.json').read_text())
for name,digest in binding['binaries'].items():
    if m.sha(b/name)!=digest:
        raise RuntimeError('binary changed since prove: '+name)
args=[b/'magnetar-verify','--vk',d/'vk.bin','--cycles','1048576',
      '--proof',d/'proof.bin','--public',d/'public.json']
proof=bytearray((d/'proof.bin').read_bytes())
proof[-1]^=1
(d/'tampered.bin').write_bytes(proof)
bad=args.copy();bad[6]=d/'tampered.bin'
m.run(bad,'fresh-e20-tamper',1)
pub=json.loads((d/'public.json').read_text())
for field in ('output','input'):
    x=pub.copy()
    x[field]=('01' if x[field][:2]=='00' else '00')+x[field][2:]
    path=d/('bad-'+field+'.json')
    path.write_text(json.dumps(x))
    bad=args.copy();bad[-1]=path
    m.run(bad,'fresh-e20-wrong-'+field,1)
m.run([b/'magnetar-preprocess','--program',m.ROOT/'guests/committed/hot-cell-increment.elf',
       '--vk',d/'other-vk.bin'],'fresh-e20-other-key')
bad=args.copy();bad[2]=d/'other-vk.bin'
m.run(bad,'fresh-e20-cross-key',1)
print('ANATOMY_SCALE_REJECTIONS_PASS tamper=REJECT output=REJECT input=REJECT crosskey=REJECT')
