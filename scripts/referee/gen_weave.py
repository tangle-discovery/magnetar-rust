#!/usr/bin/env python3
"""Build the weave-attack guest P: two independent emit-and-halt paths.
True execution (e_entry=0x1000) emits LE64(0xAA). A witness that starts at
0x101c (or jumps there mid-run) emits LE64(0xBB) — a false output for the
same committed ROM, input and vk if the entry/pc-chain is unbound."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from rvasm import asm, write_elf

code = [
    asm("addi", "a7", "zero", 3),      # 0x1000 true path
    asm("addi", "a1", "zero", 8),
    asm("addi", "a0", "zero", 0xAA),
    asm("ecall"),                       # emit aa 00 .. 00
    asm("addi", "a7", "zero", 93),
    asm("addi", "a0", "zero", 0),
    asm("ecall"),                       # halt
    asm("addi", "a7", "zero", 3),      # 0x101c decoy path
    asm("addi", "a1", "zero", 8),
    asm("addi", "a0", "zero", 0xBB),
    asm("ecall"),                       # emit bb 00 .. 00
    asm("addi", "a7", "zero", 93),
    asm("addi", "a0", "zero", 0),
    asm("ecall"),
]
write_elf(sys.argv[1] if len(sys.argv) > 1 else "/tmp/opencode/work/elf/weave.elf",
          [{"vaddr": 0x1000, "data": b"".join(c.to_bytes(4, "little") for c in code),
            "flags": 5}], 0x1000)
print("wrote weave.elf with", len(code), "instructions")
