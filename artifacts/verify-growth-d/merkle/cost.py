#!/usr/bin/env python3
"""Architectural instruction attribution; not a lower bound or CPU profile."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from measure import ROOT, expected
from qemu_abi import elf
from rvref import VM

ap=argparse.ArgumentParser()
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--raw',type=Path,required=True)
ap.add_argument('--seed',default='00'*32)
ap.add_argument('--out',type=Path,required=True)
a=ap.parse_args()
image,entry,segs=elf(a.elf)
raw=a.raw.read_bytes()
# Symbol addresses require unchanged text positions. Normalization rewrites
# AUIPC/JALR call pairs to JAL/NOP, preserving their two four-byte slots.
off=struct.unpack_from('<Q',raw,32)[0]; n=struct.unpack_from('<H',raw,56)[0]
raw_text={}
for i in range(n):
    typ,flags,offset,v,_,length,_,_=struct.unpack_from('<IIQQQQQQ',raw,off+56*i)
    if typ==1 and flags&1: raw_text[v]=raw[offset:offset+length]
for v,flags,data,_ in segs:
    if flags&1:
        assert len(raw_text[v])==len(data)
        assert all(raw_text[v][i]&3==3 for i in range(0,len(data),4))
symbols=[]
for line in subprocess.check_output(['nm','-n','-S','--defined-only',str(a.raw)],text=True).splitlines():
    parts=line.split()
    if len(parts)==4 and parts[2] in ('t','T'):
        start,size=int(parts[0],16),int(parts[1],16)
        symbols.append((start,start+size,parts[3]))
vm=VM(segs,entry,max_cycles=1048576);vm.input=bytes.fromhex(a.seed)
functions=Counter();ops=Counter();branches=Counter()
names={0x03:'load',0x23:'store',0x63:'branch',0x6f:'jal',0x67:'jalr',0x73:'ecall',0x37:'lui',0x17:'auipc'}
while not vm.halted:
    word=vm.fetch(vm.pc);op=word&127
    if op in (0x13,0x1b,0x33,0x3b):
        f3=(word>>12)&7
        name='shift' if f3 in (1,5) else 'bitwise' if f3 in (4,6,7) else 'add/sub/compare'
    else: name=names.get(op,hex(op))
    ops[name]+=1
    fn=next((name for start,end,name in symbols if start<=vm.pc<end),'unattributed')
    functions[fn]+=1
    if op==0x63: branches[f'{vm.pc:#x}']+=1
    vm.step()
assert vm.out.hex()==expected(bytes.fromhex(a.seed))
assert sum(functions.values())==sum(ops.values())==vm.cycles
report=dict(scope='Measured instruction attribution for this ELF/input only; no rigorous lower bound.',
    elf_sha256=hashlib.sha256(image).hexdigest(),seed_hex=a.seed,retired=vm.cycles,
    output=vm.out.hex(),functions=functions,operations=ops,branch_sites=branches)
a.out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
