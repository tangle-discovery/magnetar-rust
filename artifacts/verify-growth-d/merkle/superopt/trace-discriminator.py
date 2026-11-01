#!/usr/bin/env python3
"""Executable cost ledger for the unchanged best guest; no ISA/cycle changes.

Identifies actual seven-op sigma sites and counts their dynamic executions.
Counterfactual arithmetic is solely a route-selection diagnostic; it is not an
executable guest, proof, instruction lower bound or changed cost model.
"""
import argparse,hashlib,json,struct,sys
from collections import Counter
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3]
sys.path.insert(0,str(HERE.parent/'representation'))
from measure import VM,expected
from qemu_abi import elf

def ins_i(op,rd,f,rs,imm):return op|(rd<<7)|(f<<12)|(rs<<15)|(imm<<20)
def ins_r(rd,f,a,b):return 0x33|(rd<<7)|(f<<12)|(a<<15)|(b<<20)
def sites(segs):
    found={}
    for start,flags,data,_ in segs:
        if not flags&1:continue
        for off in range(0,len(data)-27,4):
            words=struct.unpack_from('<7I',data,off)
            for sigma,(r0,r1,r2) in enumerate([(2,13,22),(6,11,25)]):
                for src in range(22,30):
                    for out in [1,30]:
                        pattern=(ins_i(0x13,3,1,src,32-r0),ins_i(0x1b,4,5,src,r0),ins_r(3,6,3,4),ins_i(0x13,out,5,3,r1-r0),ins_r(out,4,out,3),ins_i(0x13,4,5,3,r2-r0),ins_r(out,4,out,4))
                        if words==pattern:found[start+off]=sigma
    return found

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--elf',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    raw,entry,segs=elf(a.elf);known=sites(segs);assert known,'no recognized big-sigma kernel'
    rows=[]
    for direction in range(4):
        seed=bytes([direction])+bytes(31);vm=VM(segs,entry,max_cycles=1048576);vm.input=seed;calls=Counter();ops=Counter()
        while not vm.halted:
            if vm.pc in known:calls[known[vm.pc]]+=1
            w=vm.fetch(vm.pc);op=w&127;f=(w>>12)&7
            if op in (0x13,0x1b,0x33,0x3b):name='shift' if f in (1,5) else 'bitwise' if f in (4,6,7) else 'add/sub/compare'
            else:name={3:'load',0x23:'store',0x63:'branch',0x6f:'jal',0x67:'jalr',0x73:'ecall',0x37:'lui',0x17:'auipc'}.get(op,str(op))
            ops[name]+=1;vm.step()
        assert vm.out.hex()==expected(seed) and sum(ops.values())==vm.cycles
        rows.append({'direction':direction,'retired':vm.cycles,'operations':dict(ops),'sigma0_dynamic_calls':calls[0],'sigma1_dynamic_calls':calls[1],'if_each_kernel_saved_one_instruction':vm.cycles-sum(calls.values()),'other_instruction_count_excluding_shift_and_bitwise':vm.cycles-ops['shift']-ops['bitwise']})
    report={'scope':'unchanged delivered guest dynamic cost ledger only; hypothetical subtraction does not compute SHA, change ISA costs or prove a universal lower bound','elf_sha256':hashlib.sha256(raw).hexdigest(),'recognized_static_sites':len(known),'rows':rows,'decision':'kernel-only shortening cannot close this fixed-trace deficit; next source route must change joint round/state/message dataflow, rather than repeat covered sigma neighborhoods','strict4096fit':False,'universal_feasibility':'UNKNOWN'}
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print('MERKLE_TRACE_DISCRIMINATOR_PASS '+json.dumps({'retired':[r['retired'] for r in rows],'kernel_calls':[[r['sigma0_dynamic_calls'],r['sigma1_dynamic_calls']] for r in rows],'one_instruction_savings_case':[r['if_each_kernel_saved_one_instruction'] for r in rows],'other_counts':[r['other_instruction_count_excluding_shift_and_bitwise'] for r in rows]}))
