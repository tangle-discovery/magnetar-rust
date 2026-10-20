#!/usr/bin/env python3
"""Referee item 3: adversarial fresh-ELF battery. Each case is
(name, segments, entry, cycles, must) where must in {'prove','fault'}:
 'prove' -> preprocess+prove+verify green AND output == my reference model
 'fault' -> the prover must exit nonzero cleanly (no panic, no proof file)
"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from rvasm import asm, write_elf

X, R, W = 1, 4, 2
def words(*xs):
    out = b""
    for x in xs:
        out += x if isinstance(x, bytes) else x.to_bytes(4, "little")
    return out

def lit(r, v):
    assert -2048 <= v <= 2047, f"lit needs li64 for {v:#x}"
    return asm("addi", r, "zero", v)

def li64(r, v):
    v &= 0xFFFFFFFFFFFFFFFF
    hi = ((v + 0x800) >> 12) & 0xFFFFF
    lo = v - ((hi << 12) & 0xFFFFFFFFFFFFFFFF)
    lo = ((lo + 0x800) & 0xFFF) - 0x800
    return words(asm("lui", r, hi), asm("addi", r, r, lo))
HALT = words(lit("a7", 93), lit("a0", 0), asm("ecall"))
def emit_a0(n=8): return words(lit("a7", 3), lit("a1", n), asm("ecall"))

def case_a_rom(nops):
    core = words(lit("a7", 93), lit("a0", 0), asm("ecall"))
    return core + words(asm("nop")) * nops

CASES = []
def add(name, segs, entry, cycles, must):
    CASES.append((name, segs, entry, cycles, must))

BASE = 0x10000
# 1. layout hostility
two = [(BASE, X | R, words(lit("a7", 3), lit("a1", 8), lit("a0", 0x77), asm("ecall")) + HALT, 0),
       (0x200000, W | R, b"\x11" * 16, 0)]
add("two-seg", two, BASE, 64, "prove")

three = [(BASE, X | R, words(lit("a7", 2), asm("ecall"), lit("a7", 3), lit("a1", 8), asm("ecall")) + HALT, 0),
         (0x300000, W | R, b"", 32),                       # BSS-only
         (0x400000, R | W, b"\xab\xcd\xef\x01\x00\x00\x00\x00", 8)]
# reads input word0, emits it, then loads 0x400000 word and emits
add("three-seg-bss", three, BASE, 64, "prove")

# gap-crossing store: flat data memory below 2^32 (only X segments are write-proof)
gapcode = words(
    li64("t2", 0x1234),
    li64("t0", 0x200008), asm("sd", "t2", 0, "t0"),   # aligned SD crossing the 12-byte segment end
    asm("ld", "a0", 0, "t0"),                          # read it back (spans the boundary)
    lit("a7", 3), lit("a1", 8), asm("ecall"),
) + HALT
add("gap-crossing-store", [(BASE, X | R, gapcode, 0), (0x200000, W | R, b"\x00" * 12, 0)], BASE, 64, "prove")

# misaligned store must fault
mis = li64("t0", 0x200001) + words(lit("t2", 1), asm("sw", "t2", 0, "t0")) + HALT
add("misaligned-sw", [(BASE, X | R, mis, 0), (0x200000, W | R, b"\x00" * 32, 0)], BASE, 64, "fault")

# store into instruction memory must fault
sx = words(li64("t0", BASE), lit("t2", 1), asm("sw", "t2", 0, "t0")) + HALT
add("store-into-text", [(BASE, X | R, sx, 0)], BASE, 64, "fault")

# store crossing 2^32 must fault
hi = li64("t0", 0xFFFFFFFFFFFFFFFC) + words(lit("t2", 1), asm("sd", "t2", 0, "t0")) + HALT
add("store-at-2^32-edge", [(BASE, X | R, hi, 0)], BASE, 64, "fault")

# 2. a_rom boundary programs
import json
A_ROM_CAL = {}  # filled by calibrate(); name -> nops

# 3. ECALL a7=2 offsets 24..32
inpcode = []
for off in range(24, 33):
    inpcode += [lit("a7", 2), lit("a0", off), asm("ecall"), lit("a7", 3), lit("a1", 8), asm("ecall")]
add("ecall2-offsets-24-32", [(BASE, X | R, words(*inpcode) + HALT, 0)], BASE, 256, "prove")

# 4. ECALL a7=3 lengths at output boundaries
len_code = li64("s0", 0x0A0B0C0D0E0F1011)
for n in (1, 2, 7, 8):
    len_code += words(lit("a7", 3), lit("a1", n), asm("addi", "a0", "s0", 0), asm("ecall"))
add("ecall3-lens", [(BASE, X | R, len_code + HALT, 0)], BASE, 128, "prove")
add("ecall3-len0", [(BASE, X | R, words(lit("a7", 3), lit("a1", 0), asm("ecall")) + HALT, 0)], BASE, 64, "fault")
add("ecall3-len9", [(BASE, X | R, words(lit("a7", 3), lit("a1", 9), asm("ecall")) + HALT, 0)], BASE, 64, "fault")

# 5. JALR unaligned target must fault (t0 = BASE+2)
jbad = words(li64("t0", BASE + 2), words(asm("jalr", "zero", "t0", 0))) + HALT
add("jalr-unaligned", [(BASE, X | R, jbad, 0)], BASE, 64, "fault")
# JALR to a mapped but non-entry aligned target: legal, must prove and continue
jok = words(li64("t0", BASE + 12), asm("jalr", "zero", "t0", 0), asm("nop"), asm("nop"),
            lit("a7", 3), lit("a1", 8), lit("a0", 0x33), asm("ecall")) + HALT
add("jalr-aligned", [(BASE, X | R, jok, 0)], BASE, 64, "prove")
# JALR to unmapped address (0x900000, no segment) must fault
jun = words(li64("t0", 0x900000), words(asm("jalr", "zero", "t0", 0))) + HALT
add("jalr-unmapped", [(BASE, X | R, jun, 0)], BASE, 64, "fault")
# branch to unaligned must fault
br = words(asm("beq", "zero", "zero", 6), HALT)
add("branch-unaligned", [(BASE, X | R, br, 0)], BASE, 64, "fault")
# entry not on a segment / entry unaligned -> loader rejects cleanly
add("entry-unaligned", [(BASE, X | R, words(lit("a7", 3), lit("a1", 8), lit("a0", 1), asm("ecall")) + HALT, 0)], BASE + 2, 64, "fault")

def build(outdir):
    os.makedirs(outdir, exist_ok=True)
    from rvasm import write_elf as we
    metas = []
    for (name, segs, entry, cycles, must) in CASES:
        path = f"{outdir}/{name}.elf"
        we(path, [{"vaddr": v, "data": d, "flags": f, "memsz": m} for (v, f, d, m) in segs], entry)
        metas.append((name, path, segs, entry, cycles, must))
    return metas

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/opencode/work/elf/fresh"
    for m in build(out):
        print(m[0], "->", m[1])
