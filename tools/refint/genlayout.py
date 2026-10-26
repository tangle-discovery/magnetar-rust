#!/usr/bin/env python3
"""genlayout.py — ELF-layout-edge wave of the hidden-probe-hunt corpus.

Appends layout-edge programs to an existing gencorpus corpus dir + its
manifest.json. Where gencorpus.py varies INSTRUCTION semantics on one fixed
ELF shape (one RX segment at 0x1000, optional RW at 0x100000, entry at
segment start), this wave varies the SEGMENT LAYOUT itself — the axis a
fresh GENERATED RV64I ELF is free to exercise:

  - multiple PF_X segments with cross-segment jumps
  - entry in the middle of a segment (junk before e_entry)
  - code at vaddr 0; data BELOW code; three segments
  - X segment with memsz beyond filesz (zero tail); loads from X ranges
    (allowed: data memory holds every segment's initial image; only
    stores into X fault)
  - adjacent X/RW segments at a page boundary
  - non-page-aligned segments (p_align = 4, vaddr 0x1004)

Each program computes a small seed-dependent result and emits it, so a
wrong load of any segment's initial image changes the public output.

Usage: genlayout.py CORPUS_DIR  (idempotent: rewrites only its own rows)
"""

import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refint  # noqa: E402
from gencorpus import (Asm, A0, A1, A7, X0, SA, SB, SC, SD, T0, T1, T2, T5)  # noqa: E402

MASK64 = (1 << 64) - 1


def layout_elf(segs, entry):
    """segs: list of dict(flags, vaddr, data(bytes), memsz, align).
    File offsets chosen congruent to vaddr mod align; returns ELF bytes."""
    # place segments back-to-back in file, honoring congruence
    parts = []
    phdrs = []
    foff = 0x1000  # headers occupy [0, 0x1000) in the file
    for s in segs:
        align = s.get("align", 0x1000)
        # smallest off >= foff with off % align == vaddr % align
        rem = (s["vaddr"] % align - foff % align) % align
        off = foff + rem
        parts.append((off, s["data"]))
        phdrs.append(dict(flags=s["flags"], vaddr=s["vaddr"], off=off,
                          filesz=len(s["data"]),
                          memsz=len(s["data"]) + s.get("bss", 0),
                          align=align))
        foff = off + len(s["data"])
    phnum = len(phdrs)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 243, 1, entry, 64, 0, 0,
                               64, 56, phnum, 0, 0, 0)
    head = ehdr + b"".join(
        struct.pack("<IIQQQQQQ", 1, p["flags"], p["off"], p["vaddr"],
                    p["vaddr"], p["filesz"], p["memsz"], p["align"])
        for p in phdrs)
    assert len(head) <= 0x1000, "headers overflow first page"
    size = max(off + len(d) for off, d in parts + [(0, b"\x00" * 0x1000)])
    buf = bytearray(b"\x00" * size)
    buf[0:len(head)] = head
    for off, d in parts:
        buf[off:off + len(d)] = d
    return bytes(buf)


def words_of(a):
    return b"".join(struct.pack("<I", w) for w in a.finish())


LAYOUTS = []


def layout(name, build, expect_refuse=False):
    LAYOUTS.append((name, build, expect_refuse))


# 1. two X segments, cross-segment jal
def two_x():
    a1 = Asm()
    a1.label("__start")
    a1.addi(A0, X0, 8)
    a1.addi(A7, X0, 2)
    a1.ecall()
    a1.mv(SB, A0)
    a1.li(T0, 0x3000)  # seg B entry
    a1.jalr(X0, T0, 0)
    b1 = Asm()
    b1.label("__start")
    b1.add(A0, SB, SB)
    b1.li(A1, 8)
    b1.addi(A7, X0, 3)
    b1.ecall()
    b1.halt()
    return dict(segs=[dict(flags=5, vaddr=0x1000, data=words_of(a1)),
                      dict(flags=5, vaddr=0x3000, data=words_of(b1)),
                      dict(flags=6, vaddr=0x100000, data=b"\x00" * 64)],
                entry=0x1000)


layout("layout-two-x-segments", two_x)


# 2. entry mid-segment (junk before e_entry)
def entry_mid():
    a = Asm()
    a.label("__start")
    a.addi(A0, X0, 8)
    a.addi(A7, X0, 2)
    a.ecall()
    a.add(A0, A0, A0)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    code = words_of(a)
    junk = struct.pack("<I", 0x00000013) * 16  # nops before entry
    return dict(segs=[dict(flags=5, vaddr=0x1000, data=junk + code)],
                entry=0x1000 + len(junk))


layout("layout-entry-mid-segment", entry_mid)


# 3. code at vaddr 0 — provable since default-port-noncolliding (the
# off-lane default port carries cell 0's true value), so no expected
# refusal anymore.
def code_at_zero():
    a = Asm()
    a.label("__start")
    a.addi(A0, X0, 0)
    a.addi(A7, X0, 2)
    a.ecall()
    a.li(A1, 1)
    a.addi(A7, X0, 3)
    a.ecall()
    a.addi(A0, X0, 8)
    a.addi(A7, X0, 2)
    a.ecall()
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=5, vaddr=0x0, data=words_of(a)),
                      dict(flags=6, vaddr=0x80000, data=b"\x00" * 64)],
                entry=0x0)


layout("layout-code-at-zero", code_at_zero)


# 4. data below code
def data_below():
    a = Asm()
    a.label("__start")
    a.addi(A0, X0, 16)
    a.addi(A7, X0, 2)
    a.ecall()
    a.li(T0, 0x1000)  # data segment
    a.sd(A0, T0, 0)
    a.ld(T1, T0, 0)
    a.mv(A0, T1)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=6, vaddr=0x1000, data=b"\xAA" * 32),
                      dict(flags=5, vaddr=0x20000, data=words_of(a))],
                entry=0x20000)


layout("layout-data-below-code", data_below)


# 5. X with zero tail (memsz > filesz) + load from the tail
def x_tail():
    a = Asm()
    a.label("__start")
    a.li(T0, 0x1000)  # own segment base
    a.ld(T1, T0, 0x40)  # inside zero tail (beyond filesz): reads 0
    a.addi(A0, X0, 8)
    a.addi(A7, X0, 2)
    a.ecall()
    a.add(A0, A0, T1)  # b + 0
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=5, vaddr=0x1000, data=words_of(a), bss=0x80),
                      dict(flags=6, vaddr=0x100000, data=b"\x00" * 64)],
                entry=0x1000)


layout("layout-x-zero-tail", x_tail)


# 6. loads read instruction bytes (initial image of an X range)
def load_from_x():
    a = Asm()
    a.label("__start")
    a.li(T0, 0x1000)  # base of own code segment
    a.ld(T1, T0, 0)  # first 8 bytes of the ELF's code (li encoding)
    a.addi(A0, X0, 8)
    a.addi(A7, X0, 2)
    a.ecall()
    a.xoring(A0, A0, T1)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.mv(A0, T1)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=5, vaddr=0x1000, data=words_of(a)),
                      dict(flags=6, vaddr=0x100000, data=b"\x00" * 64)],
                entry=0x1000)


layout("layout-load-from-x", load_from_x)


# 7. adjacent segments at a page boundary (RW right after X)
def adjacent():
    a = Asm()
    a.label("__start")
    a.addi(A0, X0, 24)
    a.addi(A7, X0, 2)
    a.ecall()
    a.li(T0, 0x2000)  # RW segment immediately after one X page
    a.sd(A0, T0, 0)
    a.ld(T1, T0, 0)
    a.mv(A0, T1)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=5, vaddr=0x1000, data=words_of(a)),
                      dict(flags=6, vaddr=0x2000, data=b"\x55" * 32)],
                entry=0x1000)


layout("layout-adjacent-segments", adjacent)


# 8. non-page-aligned segments (align 4, vaddr 0x1004)
def unaligned_segs():
    a = Asm()
    a.label("__start")
    a.addi(A0, X0, 8)
    a.addi(A7, X0, 2)
    a.ecall()
    a.li(T0, 0x4008)  # RW seg at 0x4008, align 4 (8-aligned base: sd legal)
    a.sd(A0, T0, 0)
    a.ld(T1, T0, 0)
    a.mv(A0, T1)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=5, vaddr=0x1004, data=words_of(a), align=4),
                      dict(flags=6, vaddr=0x4008, data=b"\x77" * 16,
                           align=4)],
                entry=0x1004)


layout("layout-unaligned-segments", unaligned_segs)


# 9. three segments: RW low, X mid, RW high, data round-trip both ways
def three_segments():
    a = Asm()
    a.label("__start")
    a.addi(A0, X0, 16)  # word c
    a.addi(A7, X0, 2)
    a.ecall()
    a.li(T0, 0x1000)  # RW low (initial 0xAA..)
    a.li(T5, 0x80000)  # RW high (initial 0x77..)
    a.sd(A0, T0, 0)
    a.ld(T1, T5, 0)  # initial 0x7777777777777777
    a.ld(T2, T0, 0)  # c
    a.add(A0, T1, T2)
    a.li(A1, 8)
    a.addi(A7, X0, 3)
    a.ecall()
    a.halt()
    return dict(segs=[dict(flags=6, vaddr=0x1000, data=b"\xAA" * 32),
                      dict(flags=5, vaddr=0x40000, data=words_of(a)),
                      dict(flags=6, vaddr=0x80000, data=b"\x77" * 32)],
                entry=0x40000)


layout("layout-three-segments", three_segments)


# 10. X segment whose code jumps backward over the ELF header gap
#     (jal from +0x80 back to +0x08) and reads its own earlier bytes
def backward_over_gap():
    # jal skipping over an ecall-93 poison (a taken-or-halt-invalid edge:
    # if the jump lands wrong, the program halts invalid instead of emitting)
    a2 = Asm()
    a2.label("__start")
    a2.addi(A0, X0, 8)
    a2.addi(A7, X0, 2)
    a2.ecall()
    a2.li(T0, 0)
    a2.jal(X0, "skip")
    a2.addi(A7, X0, 93)  # poison: halt-invalid path never taken
    a2.addi(A0, X0, 1)
    a2.label("skip")
    a2.add(A0, A0, A0)
    a2.li(A1, 8)
    a2.addi(A7, X0, 3)
    a2.ecall()
    a2.halt()
    return dict(segs=[dict(flags=5, vaddr=0x1000, data=words_of(a2)),
                      dict(flags=6, vaddr=0x100000, data=b"\x00" * 64)],
                entry=0x1000)


layout("layout-jal-skip-poison", backward_over_gap)


def next_pow2(n):
    p = 1
    while p < n:
        p <<= 1
    return p


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "corpus"
    man_path = os.path.join(outdir, "manifest.json")
    manifest = [e for e in json.load(open(man_path))
                if not e["name"].startswith("layout-")]
    added = 0
    for i, (name, build, expect_refuse) in enumerate(LAYOUTS):
        spec = build()
        blob = layout_elf(spec["segs"], spec["entry"])
        seed = hashlib.sha256(("magnetar-hunt|%s|%d" % (name, i)).encode()).digest()
        fname = name + ".elf"
        fpath = os.path.join(outdir, fname)
        with open(fpath, "wb") as f:
            f.write(blob)
        status, cycles, out = refint.run_file(fpath, seed, 20_000_000)
        if status != "halt":
            raise SystemExit("LAYOUT GENERATOR BUG: %s got %r" % (name, status))
        need = next_pow2(cycles + 64)
        entry = {
            "name": name, "file": fname, "category": "layout",
            "valid": True, "expect": None, "loose": False,
            "seed": seed.hex(), "status": status, "cycles": cycles,
            "output_hex": out.hex(),
            "elf_sha256": hashlib.sha256(blob).hexdigest(),
            "output_len": len(out),
            "prove_cycles": min(max(4096, need), 65536) if need <= 65536 else None,
            "expect_preprocess_refuse": bool(expect_refuse),
        }
        manifest.append(entry)
        print("%-28s %-7s cycles=%-6d out=%dB" % (name, status, cycles, len(out)))
        added += 1
    with open(man_path, "w") as f:
        json.dump(manifest, f, indent=1)
    print("---\nlayout wave: %d programs appended (%d total manifest rows)"
          % (added, len(manifest)))


if __name__ == "__main__":
    main()
