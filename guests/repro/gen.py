#!/usr/bin/env python3
"""gen.py — regenerate the minimized prover-crash reproducers (guests/repro/).

Class: fresh ELF whose control flow enters the TRAILING ZERO PADDING of a
PF_X segment (entry directly into padding, or a live JAL jumping into it).
The loader zero-pads an X segment past p_filesz; the virtual-instruction
expansion maps the trailing all-zero run to one canonical PAD row
(virt.rs: "a jump INTO padding lands on the PAD row, whose execution
faults DecodeInvalid exactly like the interpreter executing a zero word")
— but the micro executor had `unreachable!("PAD/HALT rows are never
executed")`, so magnetar-prove PANICKED (SIGABRT) instead of clean-
rejecting. rvrun/the reference interpreter fault cleanly.

Before the fix:  magnetar-prove => panic at micro.rs unreachable, exit -6
After the fix:   magnetar-preprocess OK; magnetar-prove exits 1 cleanly
                 ("illegal instruction" fault), no panic, no proof file.
"""
import struct, os, sys

def phdr(t, flags, off, vaddr, filesz, memsz, align=0x1000):
    return struct.pack("<IIQQQQQQ", t, flags, off, vaddr, vaddr, filesz, memsz, align)

def ehdr(entry, phoff, phnum):
    ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    return struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 243, 1, entry, phoff,
                       0, 0, 64, 56, phnum, 64, 0, 0)

BASE = 0x1000

# 120 bytes: X segment filesz=0 memsz=4 — the WHOLE segment is trailing
# padding; the entry resolves to the canonical PAD row and executes it.
elf = ehdr(BASE, 0x40, 1) + phdr(1, 5, 0x78, BASE, 0, 4)
assert len(elf) == 120
open(os.path.join(sys.argv[1], "pad-entry.elf"), "wb").write(elf)

# 124 bytes: one live word `jal x0, +12` (0x00C0006F) at BASE, filesz=4,
# memsz=64 — the jump lands at BASE+12, inside the trailing zero padding.
elf = ehdr(BASE, 0x40, 1) + phdr(1, 5, 0x78, BASE, 4, 64) + struct.pack("<I", 0x00C0006F)
assert len(elf) == 124
open(os.path.join(sys.argv[1], "pad-jump.elf"), "wb").write(elf)

print("wrote pad-entry.elf (120 B) and pad-jump.elf (124 B)")
