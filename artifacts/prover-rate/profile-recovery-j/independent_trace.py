#!/usr/bin/env python3
"""Independent strict interpreter for this fixed scale ELF's executed RV64I subset.
No native crate calls. Reject every unsupported instruction; no proof acceptance.
"""
import collections,hashlib,json,struct,sys
from pathlib import Path

def digest(b): return hashlib.sha256(b).hexdigest()
def run(program,seed,proof,public):
    elf=Path(program).read_bytes(); inp=Path(seed).read_bytes(); wire=Path(proof).read_bytes()
    assert len(inp)==32 and digest(inp)=='5839d51368fb6e82de43e3279a40cdd915b3f6fe79dce5d6e76b8a9fce054272'
    assert digest(elf)=='a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66'
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',elf)
    assert h[0][:6]==b'\x7fELF\x02\x01' and h[1]==2 and h[2]==243
    imem={}
    for i in range(h[10]):
        typ,flags,off,addr,_,filesz,memsz,_=struct.unpack_from('<IIQQQQQQ',elf,h[5]+i*h[9])
        if typ==1 and flags&1:
            assert filesz%4==0
            for j in range(0,filesz,4): imem[addr+j]=struct.unpack_from('<I',elf,off+j)[0]
    regs=[0]*32; regs[2]=0xfffff000; pc=h[4]; count=0; out=bytearray(); pcs=collections.Counter(); mask=(1<<64)-1
    while True:
        assert pc in imem and pc%4==0 and count<(1<<20)
        w=imem[pc]; op=w&127; rd=(w>>7)&31; f3=(w>>12)&7; rs1=(w>>15)&31; rs2=(w>>20)&31
        nxt=pc+4; count+=1; pcs[pc]+=1
        if op==0x13 and f3==0:
            imm=w>>20; imm=imm-4096 if imm&2048 else imm
            if rd: regs[rd]=(regs[rs1]+imm)&mask
        elif op==0x33 and f3==0 and w>>25==0:
            if rd: regs[rd]=(regs[rs1]+regs[rs2])&mask
        elif op==0x37:
            imm=w&0xfffff000; imm=imm-(1<<32) if imm&(1<<31) else imm
            if rd: regs[rd]=imm&mask
        elif op==0x63 and f3==1:
            imm=((w>>31)<<12)|(((w>>7)&1)<<11)|(((w>>25)&63)<<5)|(((w>>8)&15)<<1)
            if imm&4096: imm-=8192
            if regs[rs1]!=regs[rs2]: nxt=pc+imm
        elif w==0x73:
            call=regs[17]
            if call==2:
                off=regs[10]; regs[10]=int.from_bytes(inp[off:off+8].ljust(8,b'\0'),'little') if off<32 else 0
            elif call==3:
                n=regs[11]; assert 1<=n<=8
                out.extend(regs[10].to_bytes(8,'little')[:n])
            elif call==93:
                assert regs[10]==0
                break
            else: raise AssertionError(('unsupported ecall',call))
        else: raise AssertionError(('unsupported instruction',hex(pc),hex(w)))
        assert regs[0]==0
        pc=nxt
    magic,version,log_t,retired=struct.unpack_from('<4sIII',wire)
    assert magic==b'MAGP' and version==1 and log_t==20 and retired==count
    pj=json.loads(Path(public).read_bytes())
    assert pj['input']==inp.hex() and pj['program']==digest(elf) and pj['output']==out.hex()
    return {'status':'INDEPENDENT_RV64I_PASS','retired_rv64i':count,'output_hex':out.hex(),
            'proof_header_log_t':log_t,'proof_header_retired':retired,'elf_sha256':digest(elf),'seed_sha256':digest(inp),
            'pc_execution_counts':{hex(k):v for k,v in sorted(pcs.items())},
            'scope':'independent RV64I subset interpreter; no cryptographic soundness verdict'}
if __name__=='__main__': print(json.dumps(run(*sys.argv[1:]),indent=2))
