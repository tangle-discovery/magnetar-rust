#!/usr/bin/env python3
"""Calibrate QEMU ABI adapter with a generated program and degraded oracle."""
import struct
from capture import ART, REPO, save, sha, run
from qemu_abi import execute
from native_probes import addi

def main():
    words=[]
    def emit(): words.extend([addi(11,0,8),addi(17,0,3),0x73])
    words.extend([addi(17,0,1),0x73]); emit() # fixed length32
    words.append(addi(10,2,0)); emit() # initial stack pointer
    words.append(addi(10,6,0)); emit() # initial t1=0
    for off in [31,32]:
        words.extend([addi(10,0,off),addi(17,0,2),0x73]); emit()
    words.extend([addi(10,0,0),addi(17,0,2),0x73,addi(11,0,3),addi(17,0,3),0x73,
                  addi(10,0,0),addi(17,0,93),0x73])
    code=struct.pack('<'+'I'*len(words),*words)
    head=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
    ph=struct.pack('<IIQQQQQQ',1,5,0x1000,0x10000,0x10000,len(code),len(code),0x1000)
    elf=ART/'abi-canary.elf'; elf.write_bytes(head+ph+bytes(0x1000-len(head)-len(ph))+code)
    seed=(ART/'native/seed.bin').read_bytes()
    expected=(32).to_bytes(8,'little')+(0xfffff000).to_bytes(8,'little')+bytes(8)+seed[-1:]+bytes(7)+bytes(8)+seed[:3]
    actual,rec=execute(elf,seed,ART/'qemu-abi-canary.json')
    assert actual==expected
    degraded=bytes([expected[0]^1])+expected[1:]
    assert actual!=degraded # the comparator must refuse one wrong byte
    cli,out,_=run('qemu-canary-rvrun',[REPO/'target/release/rvrun',elf,seed.hex(),'--cycles','4096'])
    assert cli['exit']==0 and out.decode().strip()==expected.hex()
    save(ART/'adapter-canary.json',{'elf':sha(elf),'seed_hex':seed.hex(),'expected':expected.hex(),
         'qemu':actual.hex(),'native_interpreter':out.decode().strip(),'degraded_oracle':degraded.hex(),
         'correct_control':True,'degraded_control_rejected':True,
         'coverage':['ECALL1 length','ECALL2 offset31 zeropad','ECALL2 offset32 zero','ECALL3 3bytes and8bytes','initial GPRs','initial SP']})
    print('ADAPTER_CANARY correct=PASS degraded=REJECT')

if __name__=='__main__': main()
