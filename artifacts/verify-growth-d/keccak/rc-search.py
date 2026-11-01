#!/usr/bin/env python3
"""Finite immediate-XOR lowering search, measured from linked symbol sizes."""
from pathlib import Path
import json,re,subprocess,os
R=Path(__file__).resolve().parents[3];D=Path(__file__).resolve().parent
s=(R/'guests/tests/workloads.rs').read_text();a=s.index('const KECCAK_RC');b=s.index('\n];',a);RC=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',s[a:b])];MASK=(1<<64)-1

def sx12(v):v&=4095;return v-4096 if v>=2048 else v

def xor_constant(c):
 if c==0:return []
 if c<=2047 or c>=((1<<64)-2048):return [f'xori x10, x10, {sx12(c)}']
 return [f'li x1, {c:#x}','xor x10, x10, x1']

variants={};asm=['.option norvc','.section .text._start,"ax",@progbits','.globl _start','_start:']
for i,c in enumerate(RC):
 candidates=[xor_constant(c)]
 low=sx12(c);upper=c^(low&MASK)
 candidates.append(xor_constant(upper)+xor_constant(low&MASK))
 for pos in [31,63]:
  if (c>>pos)&1:
   candidates.append(['addi x1, x0, 1',f'slli x1, x1, {pos}','xor x10, x10, x1']+xor_constant(c^(1<<pos)))
 for j,ops in enumerate(candidates):
  label=f'rc_{i:02d}_{j}'
  variants[label]={'round':i,'constant':hex(c),'ops':ops}
  asm+=['.globl '+label,label+':']+ops+['.globl '+label+'_end',label+'_end:']
asm+=['addi x10,x0,0','addi x17,x0,93','ecall']
source='#![no_std]\n#![no_main]\nuse core::arch::global_asm;\nglobal_asm!(r#"\n'+'\n'.join(asm)+'\n"#);\n#[panic_handler]\nfn panic(_: &core::panic::PanicInfo)->! {loop {}}\n'
(D/'rc-search.rs').write_text(source)
cmd=['rustc','--edition','2021','-C','opt-level=3','-C','panic=abort','-C','target-feature=-m,-a,-c,-zbb','--target','riscv64imac-unknown-none-elf','-C','link-arg=-Tguests/link.ld','-C','link-arg=--build-id=none',str(D/'rc-search.rs'),'-o',str(D/'rc-search.elf')]
subprocess.run(cmd,cwd=R,check=True)
syms={}
for line in subprocess.check_output(['nm','-n',str(D/'rc-search.elf')],text=True).splitlines():
 p=line.split()
 if len(p)==3:syms[p[2]]=int(p[0],16)
for label,v in variants.items():v['instructions']=(syms[label+'_end']-syms[label])//4
chosen=[]
for i in range(24):
 vs=[v for v in variants.values() if v['round']==i];winner=min(vs,key=lambda v:v['instructions']);chosen.append(winner)
 print(f'round={i} normal={vs[0]["instructions"]} best={winner["instructions"]}')
report={'compile_argv':cmd,'space':'At most four deterministic immediate-XOR decompositions per round. No universal minimum claim.','baseline_sum':sum(variants[f'rc_{i:02d}_0']['instructions'] for i in range(24)),'chosen_sum':sum(v['instructions'] for v in chosen),'chosen':chosen,'variants':variants}
(D/'rc-search.json').write_text(json.dumps(report,indent=2)+'\n')
print('RC_SEARCH saved='+str(report['baseline_sum']-report['chosen_sum']))
