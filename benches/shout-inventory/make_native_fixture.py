#!/usr/bin/env python3
"""Build a tiny RV64I ELF covering ECALL effective ports and rd0/cell32.

The program leaves x11 bit63 set during input ECALLs, sets LEN8 only before
output, discards a value-producing write through rd0, emits seed[:8], then
halts. All instructions are ordinary RV64I. This is a diagnostic guest, not
a replacement for any required workload or the strict-cycle contract.
"""
import argparse
from pathlib import Path
import struct


def addi(rd, rs, imm):
    assert -2048 <= imm < 2048
    return ((imm & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('output',type=Path)
    args=ap.parse_args()
    ins=[addi(11,0,-1), (63<<20)|(11<<15)|(1<<12)|(11<<7)|0x13,
        addi(17,0,1),0x73, addi(10,0,0),addi(17,0,2),0x73,
        addi(0,10,7), addi(11,0,8),addi(17,0,3),0x73,
        addi(10,0,0),addi(17,0,93),0x73]
    code=struct.pack('<'+'I'*len(ins),*ins)
    ident=b'\x7fELF'+bytes([2,1,1])+bytes(9)
    header=ident+struct.pack('<HHIQQQIHHHHHH',2,243,1,0x1000,64,0,0,64,56,1,0,0,0)
    program=struct.pack('<IIQQQQQQ',1,5,120,0x1000,0x1000,len(code),len(code),4)
    args.output.write_bytes(header+program+code)
    print('SHOUT_ECALL_RD0_FIXTURE',len(ins),'RV64I instructions',len(header+program+code),'ELF bytes')


if __name__=='__main__':
    main()
