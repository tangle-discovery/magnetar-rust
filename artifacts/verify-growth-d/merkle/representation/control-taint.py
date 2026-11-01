#!/usr/bin/env python3
"""Bit-level all-other-input-unknown control/address audit, four direction cells.

This audits one ELF's control flow. It is not a full symbolic SHA correctness
proof, a universal implementation lower bound, or strict4096 acceptance.
"""
import argparse,sys,json,hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[3]
sys.path.insert(0,str(ROOT/'artifacts/verify-growth-d/merkle/resume'))
from measure import VM, expected
from qemu_abi import elf
M=(1<<64)-1

def spread(t,n=64):
    for s in (1,2,4,8,16,32):t|=t<<s
    return t&((1<<n)-1)
def word(t):return (t&0xffffffff) | ((M^0xffffffff) if t&(1<<31) else 0)
def bitop(f,a,b,ta,tb):
    if f==4:return ta|tb
    if f==7:return (ta&(tb|b)) | (tb&(ta|a))
    if f==6:return ((ta&(tb|~b)) | (tb&(ta|~a)))&M
    raise AssertionError(f)

def audit(path,direction,fix_direction=True):
    _,entry,segs=elf(path);vm=VM(segs,entry,max_cycles=1048576)
    seed=bytes([direction])+bytes(31);vm.input=seed
    regs=[0]*32;mem={};branches={};indirect=0;accesses=0;calls=[]
    def require(t,what):
        if t:raise AssertionError(f'{what} depends on unfixed input at pc={vm.pc:#x} mask={t:#x}')
    while not vm.halted:
        w=vm.fetch(vm.pc);op=w&127;rd=(w>>7)&31;f=(w>>12)&7;rs1=(w>>15)&31;rs2=(w>>20)&31
        a,b=vm.x[rs1],vm.x[rs2];ta,tb=regs[rs1],regs[rs2];im=w>>20
        if im&0x800:im-=4096
        result=None
        if w==0x73:
            require(regs[17],'ecall service');svc=vm.x[17];calls.append(svc)
            if svc==1:rd=10;result=0
            elif svc==2:
                require(regs[10],'input offset');off=vm.x[10];rd=10;result=0
                for byte in range(8):
                    if off+byte<32:result|=255<<(8*byte)
                if off==0 and fix_direction:result&=~3
            elif svc==3:require(regs[11],'output length')
            elif svc==93:require(regs[10],'exit status')
            else:raise AssertionError(svc)
        elif op in (0x37,0x17,0x6f):result=0
        elif op==0x67:
            require(ta,'indirect jump target');indirect+=1;result=0
        elif op==0x63:
            require(ta|tb,'branch condition');branches[f'{vm.pc:#x}']=branches.get(f'{vm.pc:#x}',0)+1
        elif op==0x03:
            require(ta,'load address');n={0:1,1:2,2:4,3:8}[f&3];addr=(a+im)&M;accesses+=1
            result=sum(mem.get(addr+i,0)<<(8*i) for i in range(n))
            if f<4 and n<8 and result&(1<<(8*n-1)):result|=M^((1<<(8*n))-1)
        elif op==0x23:
            require(ta,'store address');imm=((w>>25)<<5)|((w>>7)&31)
            if imm&0x800:imm-=4096
            n={0:1,1:2,2:4,3:8}[f];addr=(a+imm)&M;accesses+=1
            for i in range(n):mem[addr+i]=(tb>>(8*i))&255
        elif op in (0x13,0x1b,0x33,0x3b):
            isword=op in (0x1b,0x3b);size=32 if isword else 64;mask=(1<<size)-1
            immediate=op in (0x13,0x1b);rhs=im&M if immediate else b;tr=0 if immediate else tb
            if f==0:result=spread(ta|tr,size)
            elif f in (4,6,7):
                result=0 if not immediate and rs1==rs2 and f==4 else bitop(f,a,rhs,ta,tr)
            elif f in (1,5):
                countmask=size-1;require(tr&countmask,'shift count');s=rhs&countmask
                if f==1:result=(ta<<s)&mask
                else:
                    result=(ta&mask)>>s
                    arithmetic=((w>>30)&1)==1
                    if arithmetic and s and ta&(1<<(size-1)):result|=mask^((1<<(size-s))-1)
            elif f in (2,3):result=int(bool(ta|tr))
            else:raise AssertionError((hex(vm.pc),hex(w)))
            if isword:result=word(result)
        elif op==0x0f:pass
        else:raise AssertionError((hex(vm.pc),hex(w)))
        vm.step()
        if result is not None and rd:regs[rd]=result&M
        regs[0]=0
    assert vm.out.hex()==expected(seed)
    return dict(direction=direction,retired=vm.cycles,branches=branches,indirect_jumps=indirect,memory_accesses=accesses,ecalls=calls,output_bytes=len(vm.out),unfixed_input_bits=254)

def calibration():
    # Known-zero AND must remove dependency; OR with known-one does too.
    assert bitop(7,0,0,M,0)==0
    assert bitop(6,0,M,M,0)==0
    assert bitop(7,0,M,M,0)==M
    assert spread(1)==M and word(1<<31)==(M^( (1<<31)-1))
    # Addition/subtraction: any unknown lower bit may affect higher bits.
    for a in range(4):
        for b in range(4):
            for ta in range(4):
                for tb in range(4):
                    t=spread(ta|tb,2)
                    for x in range(4):
                        for y in range(4):
                            if ((x^a)&~ta)==0 and ((y^b)&~tb)==0:
                                for sign in (1,-1):
                                    assert ((((x+sign*y)^(a+sign*b))&3)&~t)==0
    # Exhaustively check every bitwise abstract transfer on two-bit domains.
    for f in (4,6,7):
        for a in range(4):
            for b in range(4):
                for ta in range(4):
                    for tb in range(4):
                        t=bitop(f,a,b,ta,tb)&3
                        op={4:lambda x,y:x^y,6:lambda x,y:x|y,7:lambda x,y:x&y}[f]
                        base=op(a,b)
                        for x in range(4):
                            for y in range(4):
                                if ((x^a)&~ta)==0 and ((y^b)&~tb)==0:
                                    assert ((op(x,y)^base)&~t)==0

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--elf',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    calibration()
    rows=[audit(a.elf,d) for d in range(4)]
    try:audit(a.elf,0,False)
    except AssertionError as e:
        assert 'branch condition depends on unfixed input' in str(e);canary=str(e)
    else:raise AssertionError('calibration failed: no unfixed direction rejected')
    report=dict(elf_sha256=hashlib.sha256(a.elf.read_bytes()).hexdigest(),scope='all seeds control/address audit for this ELF, conditional on sound transfer semantics; full SHA output proof is not claimed; universal feasibility UNKNOWN',domain='four cells fixing seed bits0,1; all254 other bits unknown',calibration='exhaustive two-bit bitwise abstract transfers plus unfixed-direction canary',canary=canary,rows=rows)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'MERKLE_CONTROL_TAINT_PASS cells=4 retired_min={min(r["retired"] for r in rows)} retired_max={max(r["retired"] for r in rows)} unfixed_direction_canary=REJECTED')
