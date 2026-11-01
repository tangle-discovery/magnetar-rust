#!/usr/bin/env python3
"""Check ELF-resident carry table and exact algebra, including high-bit carries."""
from pathlib import Path
import hashlib,json,struct,sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from measure import VM,ROOT
from qemu_abi import elf
image,entry,segs=elf(HERE/'carry-table/candidate.elf')
def at(addr,n):
    for v,f,b,m in segs:
        if not f&1 and v<=addr and addr+n<=v+len(b):return b[addr-v:addr-v+n]
    raise ValueError(addr)
def ror(x,n):return ((x>>n)|(x<<(32-n)))&0xffffffff
def sig(x,s):return ror(x,s[0])^ror(x,s[1])^ror(x,s[2])
checks=0
for y in range(512):
    fields=struct.unpack('<4I',at(768+16*y,16))
    for j,offset in enumerate([257,259]):
        for low in [0,1,(1<<23)-1,0x555555,0x2aaaaa]:
            actual=(y<<23)|low;base=(actual-(offset<<23))&0xffffffff
            assert actual&((1<<23)-1)==base&((1<<23)-1)
            for k,s in enumerate([(2,13,22),(6,11,25)]):
                assert fields[2*j+k]==sig(actual,s)^sig(base,s)
                checks+=1
report=dict(elf_sha256=hashlib.sha256(image).hexdigest(),elf_table_sha256=hashlib.sha256(at(768,8192)).hexdigest(),checks=checks,
    high9_cells=512,public_offsets=[257,259],low23_witnesses=[0,1,(1<<23)-1,0x555555,0x2aaaaa],
    algebra='For every low23 value, addition of offset<<23 preserves low23 and rotates high9 modulo512. Sigma is XOR-linear, so its correction depends only on that exact high9 carry difference.',
    scope='Universal correction-table identity only; not universal SHA implementation feasibility or full-system soundness.')
(HERE/'table-audit.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'MERKLE_CARRY_TABLE_AUDIT_PASS checks={checks}')
