#!/usr/bin/env python3
"""gen_fresh_batch.py — verdict-hunt FRESH adversarial corpus (2026-10-25).

New seeds, committed generators' parameter spaces only:

  chaos-N      fresh seeded random legal programs (gen_wide._chaos at
               seeds 101..140 — the wide campaign's chaos space, new draws)
  nh-*         NON-HALTING guests (never covered by any committed battery:
               every wide/referee/v6 guest halts by construction). The
               prover doubles the budget to the 2^24 cap and must return
               a CLEAN nonzero exit (no panic, no OOM kill, no proof).
  mal-*        MALFORMED PROGRAM FILES (file-level, upstream of the ELF
               loader's Err surface): truncations at header/phdr/code
               boundaries, bad magic, ELFCLASS32, ET_DYN, wrong machine,
               nonzero flags, phnum 0, phoff OOB, phentsize 0, entry huge,
               filesz past EOF, absurd memsz, p_align 3, all-zero 1 MiB,
               non-ELF text, empty. preprocess must reject each cleanly
               (nonzero exit, no panic).
  flt-*        fresh FAULT draws inside gen_wide's fault-class space
               (new instances of misalign/store-X/ecall-edge/pad classes,
               new bases/registers from a seeded rng).

usage: gen_fresh_batch.py <outdir>          (writes ELFs + expect.tsv)
"""
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "guests", "tools"))

import gen_wide  # noqa: E402  (re-exports everything below from fresh_battery)
from fresh_battery import (  # noqa: E402
    VM, X0, A0, A1, A7, T0, T1, T2,
    ADDI, ECALL, NOP, LUI, JALR,
    j_type, b_type, i_type, s_type, r_type,
)

SEED_HEX = "1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2"
CHAOS_FIRST, CHAOS_COUNT = 101, 140
TEXT_BASE, DATA_BASE = gen_wide.TEXT_BASE, gen_wide.DATA_BASE
build_elf2, seg_x, seg_d = gen_wide.build_elf2, gen_wide.seg_x, gen_wide.seg_d


def words(*xs):
    out = b""
    for x in xs:
        out += x if isinstance(x, bytes) else x.to_bytes(4, "little")
    return out


def lit(r, v):
    return ADDI(r, X0, v)


HALT = words(lit(A7, 93), lit(A0, 0), ECALL)


# ---------------------------------------------------------------- chaos
def gen_chaos(outdir, rows):
    for s in range(CHAOS_FIRST, CHAOS_COUNT + 1):
        name = f"chaos-{s}"
        elf = gen_wide._chaos(s)
        with open(f"{outdir}/{name}.elf", "wb") as fh:
            fh.write(elf)
        out, retired = VM(elf, bytes.fromhex(SEED_HEX)).run()
        rows.append((name, "prove", len(elf), retired, out.hex(), "-"))


# ------------------------------------------------------------- non-halt
def gen_nonhalt(outdir, rows):
    # pure spin: `jal 0` forever (the minimal non-halting program)
    spin = words(j_type(0, X0))
    with open(f"{outdir}/nh-spin.elf", "wb") as fh:
        fh.write(build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, spin)]))
    rows.append(("nh-spin", "nonhalt", len(spin) + 120, "-", "-",
                 "clean-reject expected (budget cap)"))

    # spin after an emit: output exists, halt never comes
    emit_spin = words(
        ADDI(A7, X0, 3), ADDI(A1, X0, 8), ADDI(A0, X0, 0x5A), ECALL,
        j_type(0, X0),
    )
    with open(f"{outdir}/nh-emit-spin.elf", "wb") as fh:
        fh.write(build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, emit_spin)]))
    rows.append(("nh-emit-spin", "nonhalt", len(emit_spin) + 120, "-", "-",
                 "clean-reject expected (budget cap)"))

    # backward jump over a body: a real loop that never exits
    loop = words(NOP, NOP, NOP, j_type(-16, X0))
    with open(f"{outdir}/nh-loop.elf", "wb") as fh:
        fh.write(build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, loop)]))
    rows.append(("nh-loop", "nonhalt", len(loop) + 120, "-", "-",
                 "clean-reject expected (budget cap)"))

    # indirect spin: t0 = &jalr; jalr t0
    indir = words(
        LUI(T0, TEXT_BASE >> 12),
        ADDI(T0, T0, (TEXT_BASE + 8) & 0xFFF),
        JALR(X0, T0, 0),
        NOP, NOP, NOP,
    )
    with open(f"{outdir}/nh-jalr-spin.elf", "wb") as fh:
        fh.write(build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, indir)]))
    rows.append(("nh-jalr-spin", "nonhalt", len(indir) + 120, "-", "-",
                 "clean-reject expected (budget cap)"))


# ------------------------------------------------------- malformed files
def good_small_elf():
    body = words(lit(A7, 93), lit(A0, 0), ECALL)
    return build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, body)])


def gen_malformed(outdir, rows):
    base = good_small_elf()
    n = len(base)

    def put(name, blob, note):
        with open(f"{outdir}/{name}.elf", "wb") as fh:
            fh.write(blob)
        rows.append((name, "reject-file", len(blob), "-", "-", note))

    for cut in (0, 4, 32, 52, 63, 64, 80, n - 1):
        put(f"mal-trunc-{cut}", base[:cut], f"truncated to {cut} of {n} bytes")
    b = bytearray(base); b[0] = 0x7E
    put("mal-badmagic", bytes(b), "no ELF magic")
    b = bytearray(base); b[4] = 1
    put("mal-elf32", bytes(b), "ELFCLASS32")
    b = bytearray(base); b[16] = 3
    put("mal-etdyn", bytes(b), "ET_DYN not ET_EXEC")
    b = bytearray(base); struct.pack_into("<H", b, 18, 242)
    put("mal-machine242", bytes(b), "e_machine 242 (not 243)")
    b = bytearray(base); struct.pack_into("<I", b, 48, 1)
    put("mal-flags1", bytes(b), "nonzero e_flags")
    b = bytearray(base); struct.pack_into("<H", b, 56, 0)
    put("mal-phnum0", bytes(b), "zero program headers")
    b = bytearray(base); struct.pack_into("<Q", b, 32, 0xFFFFFFF0)
    put("mal-phoff-oob", bytes(b), "e_phoff far past EOF")
    b = bytearray(base); struct.pack_into("<H", b, 54, 0)
    put("mal-phentsize0", bytes(b), "e_phentsize 0")
    b = bytearray(base); struct.pack_into("<Q", b, 32, 1 << 40)
    put("mal-entry-huge", bytes(b), "e_entry at 2^40")
    b = bytearray(base); struct.pack_into("<Q", b, 96, 1 << 30)
    put("mal-filesz-huge", bytes(b), "p_filesz 2^30 past EOF")
    b = bytearray(base); struct.pack_into("<Q", b, 104, (1 << 48) - 1)
    put("mal-memsz-huge", bytes(b), "p_memsz ~2^48")
    b = bytearray(base); struct.pack_into("<Q", b, 112, 3)
    put("mal-align3", bytes(b), "p_align 3 (non pow2)")
    # phdr-table lies: claim 64 phdrs (file holds 1)
    b = bytearray(base); struct.pack_into("<H", b, 56, 64)
    put("mal-phnum64-lie", bytes(b), "e_phnum 64, file holds 1")
    # two PT_LOADs overlapping in memsz (elf.rs Overlap)
    ov = bytearray(base)
    extra = bytearray(56)
    struct.pack_into("<II", extra, 0, 1, 6)
    struct.pack_into("<QQQ", extra, 8, 120, DATA_BASE + 8, DATA_BASE + 8)
    struct.pack_into("<QQ", extra, 32, 0, 32)
    struct.pack_into("<Q", extra, 48, 4)
    ov[64 + 56:64 + 56] = extra  # second phdr after the first
    struct.pack_into("<H", ov, 56, 2)  # phnum 2
    struct.pack_into("<Q", ov, 96 + 56 + 8, 120)  # fix p_offset of 2nd
    put("mal-overlap-segs", bytes(ov), "two PT_LOADs overlapping in memsz")
    # p_offset far past EOF with tiny filesz
    b = bytearray(base); struct.pack_into("<Q", b, 72, 1 << 28)
    put("mal-offset-oob", bytes(b), "p_offset 2^28 past EOF")
    # entry inside a D segment (no X)
    b = bytearray(base); struct.pack_into("<Q", b, 24, DATA_BASE)
    put("mal-entry-in-dseg", bytes(b), "e_entry inside the D segment")
    # entry EXACTLY at X-segment end (one past the last byte)
    b = bytearray(base); struct.pack_into("<Q", b, 24, TEXT_BASE + 12)
    put("mal-entry-at-xend", bytes(b), "e_entry == X segment end")
    # zero-size PT_LOAD (memsz 0 filesz 0)
    b = bytearray(base); struct.pack_into("<Q", b, 96, 0)
    struct.pack_into("<Q", b, 104, 0)
    put("mal-load-size0", bytes(b), "PT_LOAD with filesz=memsz=0")
    # X segment without PF_X executed
    b = bytearray(base); struct.pack_into("<I", b, 64 + 4, 4)
    put("mal-xseg-nox", bytes(b), "executed segment lacks PF_X")
    put("mal-zero-1mib", b"\x00" * (1 << 20), "1 MiB of zeros")
    put("mal-text", b"#!/bin/sh\necho not an elf\n", "non-ELF text file")
    put("mal-empty", b"", "empty file")


# --------------------------------------------------------- fresh faults
def gen_faults(outdir, rows, rng):
    TB = rng.choice([0x10000, 0x11000, 0x90000])

    def fault(name, body, note, segs=None):
        blob = words(*body) + HALT
        segs = segs if segs is not None else [
            seg_d(DATA_BASE, bytes(rng.randrange(256) for _ in range(64)), 64)]
        elf = build_elf2(TB, [seg_x(TB, blob)] + segs)
        with open(f"{outdir}/{name}.elf", "wb") as fh:
            fh.write(elf)
        rows.append((name, "fault", len(elf), "-", "-", note))

    off = rng.randrange(1, 7)
    fault(f"flt-mis-ld-{off}",
          [LUI(T0, DATA_BASE >> 12), ADDI(T0, T0, off & 0xFFF),
           i_type(0x03, 3, 0, T1, T0)],
          f"misaligned LD at +{off}")
    fault("flt-mis-sd",
          [LUI(T0, DATA_BASE >> 12), ADDI(T0, T0, 1), s_type(3, 0, T0, T2)],
          "misaligned SD at +1")
    fault("flt-store-x",
          [LUI(T0, TB >> 12), s_type(2, 0, T0, T2)],
          "SW into the X segment")
    fault("flt-jalr-mis",
          [LUI(T0, TB >> 12), ADDI(T0, T0, 2), JALR(X0, T0, 0)],
          "JALR to pc%4==2")
    fault("flt-branch-unaligned", [b_type(0, 6, X0, X0)],
          "BEQ to pc+6 (odd-word)")
    fault("flt-ecall-a7-bad",
          [ADDI(A7, X0, rng.choice([5, 17, 64, 92, 95])), ECALL],
          "ECALL with undocumented a7")
    fault("flt-ecall3-len0",
          [ADDI(A7, X0, 3), ADDI(A1, X0, 0), ECALL], "ECALL 3 with len 0")
    fault("flt-ecall3-len9",
          [ADDI(A7, X0, 3), ADDI(A1, X0, 9), ECALL], "ECALL 3 with len 9")
    fault("flt-ecall93-bad",
          [ADDI(A7, X0, 93), ADDI(A0, X0, 7), ECALL], "ECALL 93 with a0=7")
    fault("flt-ebreak", [0x00100073], "EBREAK")
    fault("flt-badword", [0xFFFFFFFF], "undecodable word")
    fault("flt-mul", [r_type(0x33, 0, 1, T0, T0, T1)], "M-ext MUL executed")
    # fresh edges (2026-10-25 gate-crunch extension)
    # ld at a huge (LUI sign-extended) address is LEGAL per both the model
    # and the engine (window-wrap read; sweep B1 measured it proving at
    # gate 1792920652) — so it is a prove-class draw, kept as such:
    ld_neg = words(LUI(T0, 0xFFFFF), i_type(0x03, 3, 0, T1, T0)) + HALT
    elf = build_elf2(TB, [seg_x(TB, ld_neg)])
    with open(f"{outdir}/prv-ld-negaddr.elf", "wb") as fh:
        fh.write(elf)
    out, retired = VM(elf, bytes.fromhex(SEED_HEX)).run()
    rows.append(("prv-ld-negaddr", "prove", len(elf), retired, out.hex(),
                 "LD at 0xFFFFFFFFFFFFF000 — legal (window-wrap), proves"))
    fault("flt-jal-back-below",
          [j_type(-8, X0)], "JAL to entry-8 (fetch below the X segment)")
    fault("flt-ecall2-hugeoff",
          [LUI(A0, 0xFFFFF), ADDI(A7, X0, 2), ECALL],
          "ECALL 2 with offset ~0xFFFFF000 (input window is 32 B)")
    # pad-entry class at a fresh size: whole X segment is trailing zeros
    with open(f"{outdir}/flt-pad-entry.elf", "wb") as fh:
        fh.write(build_elf2(TB, [(1, TB, 5, b"", rng.choice([4, 16, 64]), 4)]))
    rows.append(("flt-pad-entry", "fault", 184, "-", "-", "entry executes the PAD row"))
    # live JAL into trailing zero padding at a fresh offset
    jd = rng.choice([12, 16, 24])
    with open(f"{outdir}/flt-pad-jump.elf", "wb") as fh:
        fh.write(build_elf2(TB, [(1, TB, 5, words(j_type(jd, X0)), 128, 4)]))
    rows.append(("flt-pad-jump", "fault", 184, "-", "-", "live JAL into trailing zero pad"))
    # fetch off the X segment end
    with open(f"{outdir}/flt-fetch-oob.elf", "wb") as fh:
        fh.write(build_elf2(TB, [seg_x(TB, words(ADDI(T0, X0, 1), ADDI(T1, X0, 2)))]))
    rows.append(("flt-fetch-oob", "fault", 152, "-", "-", "runs off the X segment end"))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "benches/verdict-hunt/corpus"
    os.makedirs(outdir, exist_ok=True)
    rows = []
    rng = random.Random(0xC0FFEE)
    gen_chaos(outdir, rows)
    gen_nonhalt(outdir, rows)
    gen_malformed(outdir, rows)
    gen_faults(outdir, rows, rng)
    with open(f"{outdir}/expect.tsv", "w") as fh:
        fh.write("name\tkind\telf_bytes\tretired\tmodel_output\tnote\n")
        for r in rows:
            fh.write("\t".join(str(x) for x in r) + "\n")
    print(f"wrote {len(rows)} cases to {outdir}/expect.tsv")
    for r in rows:
        print("\t".join(str(x) for x in r))


if __name__ == "__main__":
    main()
