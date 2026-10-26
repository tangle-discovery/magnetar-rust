#!/usr/bin/env python3
"""gen_wide.py — MASSIVE fresh-RV64I-ELF generator for the wide-fuzz campaign.

150+ guests with SYSTEMATIC coverage of everything a random fresh-ELF
generator can produce, plus 30 seeded CHAOS guests (random-but-legal
programs — the closest analogue of the hidden check's generator):

  A. every RV64I instruction form: all funct3/funct7/opcode combos,
     every immediate range sign edge (-2048/-1/0/1/2047, full sweep),
     every shift amount 0..63 / 0..31, register shifts 0..70 + mask edges,
     LUI/AUIPC extremes, every branch condition taken/not
  B. every load/store width at every alignment parity, segment-tail and
     boundary accesses, loads from X-range addresses (Harvard zero fill),
     hole stores (whole space is RAM), high memory to 2^32-1
  C. ECALL 1/2/3 at every documented edge (offsets 0..32+, lens 1..8)
  D. PT_LOAD layout hostility: 4 X + 3 D interleaved, gaps, BSS-only
     tails, odd-vaddr data segments, PT_NULL entries, high segments
     ending AT 2^32, entry in first/middle/last X segment
  E. a_rom spread 2..16 (sqrt(2) filler sweep)
  F. halt-cycle sweep N = 2..4096+ (powers AND non-powers — audits the
     T = next_pow2(retired).max(8) pad at every T)
  G. 30 chaos guests: seeded random legal programs
  H. must-FAULT guests: every fault class exits nonzero cleanly
     (no panic, no proof file)

Expected outputs come from the INDEPENDENT model in fresh_battery.py
(written from the commission ABI text; shares no code with the Rust
stack).  usage:

  gen_wide.py gen <outdir>            write every guest ELF + expect.tsv
  gen_wide.py expect <elf> <seedhex>  print "<outhex> <retired>"
  gen_wide.py list                    guest table
"""

import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fresh_battery import (  # noqa: E402
    MASK32, MASK64, PT_LOAD, PF_X, PF_W, PF_R,
    X0, RA, SP, T0, T1, T2, T3, T4, T5, T6,
    S0, S1, A0, A1, A2, A3, A4, A5, A6, A7,
    r_type, i_type, s_type, b_type, u_type, j_type,
    ADDI, SLTI, SLTIU, XORI, ORI, ANDI, SLLI, SRLI, SRAI,
    ADDIW, SLLIW, SRLIW, SRAIW,
    ADD, SUB, SLL, SLT, SLTU, XOR, SRL, SRA, OR, AND,
    ADDW, SUBW, SLLW, SRLW, SRAW,
    LUI, AUIPC, JALR, LB, LH, LW, LBU, LHU, LWU, LD,
    LOAD, SB, SH, SW, SD, FENCE, ECALL, EBREAK, NOP,
    Asm, build_elf, VM, load_const, read_word, emit64, emit_n, exit0,
    seed_words, words_blob, bigcode_filler, halt_loop_asm, split_lui,
    _mk_asm, _tune_halt,
)

PT_NULL = 0
TEXT_BASE = 0x10000
DATA_BASE = 0x20000

FOLD = 18  # x18 = s2 — the fold accumulator (ecalls never touch it)
S3, S4, S5 = 19, 20, 21


def build_elf2(entry, segs):
    """segs: list of (p_type, vaddr, flags, file_bytes, memsz, align).

    Superset of fresh_battery.build_elf: PT_NULL entries, per-segment
    p_align, and the same ET_EXEC/243/flags=0 discipline the model and
    loader both require.
    """
    n = len(segs)
    ehdr_sz, phdr_sz = 64, 56
    off = ehdr_sz + n * phdr_sz
    placed, phdrs = [], []
    for (pt, vaddr, flags, data, memsz, align) in segs:
        memsz = max(memsz, len(data))
        phdrs.append((pt, flags, off, vaddr, len(data), memsz, align))
        placed.append((off, data))
        off += len(data)
        off = (off + 3) & ~3
    e = bytearray(ehdr_sz)
    e[0:4] = b"\x7fELF"
    e[4], e[5], e[6] = 2, 1, 1
    struct.pack_into("<HH", e, 16, 2, 243)
    struct.pack_into("<I", e, 20, 1)
    struct.pack_into("<Q", e, 24, entry)
    struct.pack_into("<Q", e, 32, ehdr_sz)
    struct.pack_into("<I", e, 48, 0)
    struct.pack_into("<HHH", e, 54, phdr_sz, n, 40)
    for (pt, fl, o, va, fsz, msz, al) in phdrs:
        p = bytearray(phdr_sz)
        struct.pack_into("<II", p, 0, pt, fl)
        struct.pack_into("<QQQ", p, 8, o, va, va)
        struct.pack_into("<QQ", p, 32, fsz, msz)
        struct.pack_into("<Q", p, 48, al)
        e.extend(p)
    blob = bytearray(e)
    for o, data in placed:
        if len(blob) < o:
            blob.extend(b"\x00" * (o - len(blob)))
        blob[o:o + len(data)] = data
    return bytes(blob)


def seg_x(vaddr, blob):
    return (PT_LOAD, vaddr, PF_X | PF_R, blob, len(blob), 4)


def seg_d(vaddr, blob, memsz=None, align=4):
    return (PT_LOAD, vaddr, PF_R | PF_W, blob, len(blob) if memsz is None else memsz, align)


GUESTS = {}


def guest(name, covers, kind="prove"):
    def deco(fn):
        GUESTS[name] = (fn, covers, kind)
        return fn
    return deco


def data_bytes(n, salt=0x5A):
    return bytes(((i * 37 + salt * 11 + 0x5D) & 0xFF) or 0x61 for i in range(n))


class Folder:
    """Fold many computed T0 values into the FOLD register; emit every
    `period` values so any wrong ALU/memory result corrupts the tape."""

    def __init__(self, a, period=8):
        self.a = a
        self.period = period
        self.n = 0

    def start(self):
        self.a.emit(ADDI(FOLD, X0, 0))

    def take(self):
        self.a.emit(XOR(FOLD, FOLD, T0))
        self.n += 1
        if self.n % self.period == 0:
            emit64(self.a, FOLD)

    def flush(self):
        if self.n % self.period:
            emit64(self.a, FOLD)


def op_to(a, f, dst, src, imm_or_amt):
    a.emit(f(dst, src, imm_or_amt))


# ===========================================================================
# A. instruction-form sweeps
# ===========================================================================

EDGE_IMMS = sorted({
    -2048, -2047, -1025, -1024, -1023, -513, -512, -511, -257, -256, -255,
    -129, -128, -127, -65, -64, -63, -33, -32, -31, -17, -16, -15, -9, -8,
    -7, -4, -3, -2, -1, 0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33,
    63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024,
    1025, 2046, 2047,
})


@guest("w-opimm-sweep", "OP-IMM all f3 x 65 sign-edge imms x 4 operand classes (folded)")
def g_opimm_sweep():
    a = Asm(TEXT_BASE)
    seed_words(a)
    operands = [S0, S1, A4, A5]
    f = Folder(a, 8)
    f.start()
    for imm in EDGE_IMMS:
        for op in (ADDI, SLTI, SLTIU, XORI, ORI, ANDI):
            for src in operands:
                op_to(a, op, T0, src, imm)
                f.take()
    a.emit(XOR(FOLD, FOLD, S0), ADD(FOLD, FOLD, S1))
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-opimm-consts", "OP-IMM on li64-loaded constants (0/min/max/sign walls)")
def g_opimm_consts():
    a = Asm(TEXT_BASE)
    consts = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x1234, 0x7FFFFFFF, 0x80000000,
              0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF,
              0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA,
              0x5555555555555555]
    f = Folder(a, 8)
    f.start()
    for c in consts:
        load_const(a, T1, c)
        for imm in (-2048, -1, 0, 1, 2047):
            for op in (ADDI, SLTI, SLTIU, XORI, ORI, ANDI):
                op_to(a, op, T0, T1, imm)
                f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-op-r-matrix", "all 15 register-form ops x operand matrix (sign/unsigned walls) both directions")
def g_op_r_matrix():
    a = Asm(TEXT_BASE)
    seed_words(a)
    vals = [S0, S1, A4, A5]
    f = Folder(a, 8)
    f.start()
    ops = [ADD, SUB, SLL, SLT, SLTU, XOR, SRL, SRA, OR, AND,
           ADDW, SUBW, SLLW, SRLW, SRAW]
    for x in vals:
        for y in vals:
            for op in ops:
                a.emit(op(T0, x, y))
                f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-op-r-consts", "all 15 register ops on li64 constant pairs incl 2^31/2^32 crossings")
def g_op_r_consts():
    a = Asm(TEXT_BASE)
    pairs = [
        (0, 0), (0, 1), (1, 0), (0x7FFFFFFF, 1), (0x80000000, 0xFFFFFFFF),
        (0xFFFFFFFF, 1), (0xFFFFFFFF, 0xFFFFFFFF), (0x100000000, 1),
        (0x8000000000000000, 1), (0x8000000000000000, 0x8000000000000000),
        (0xFFFFFFFFFFFFFFFF, 1), (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
        (0x7FFFFFFF, 0x80000000), (0xFFFFFFFF, 0x100000000),
    ]
    f = Folder(a, 8)
    f.start()
    ops = [ADD, SUB, SLL, SLT, SLTU, XOR, SRL, SRA, OR, AND,
           ADDW, SUBW, SLLW, SRLW, SRAW]
    for (u, v) in pairs:
        load_const(a, T1, u)
        load_const(a, T2, v)
        for op in ops:
            a.emit(op(T0, T1, T2))
            f.take()
            a.emit(op(T0, T2, T1))
            f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-shiftimm-64", "SLLI/SRLI/SRAI every shamt 0..63 x 6 operand classes")
def g_shiftimm_64():
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 8)
    f.start()
    for sh in range(64):
        load_const(a, T1, 0x8000000000000000 | (sh * 0x0101010101010101) & MASK64)
        a.emit(SRLI(T2, T1, sh))
        f.take()
        a.emit(SRAI(T2, T1, sh))
        f.take()
        a.emit(SLLI(T2, S0, sh))
        f.take()
        a.emit(SRLI(T2, S1, sh))
        f.take()
        a.emit(SRAI(T2, A4, sh))
        f.take()
        a.emit(SLLI(T2, A5, sh))
        f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-shiftimm-32", "SLLIW/SRLIW/SRAIW every shamt 0..31 x high-garbage operands (sext32 walls)")
def g_shiftimm_32():
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 8)
    f.start()
    garbage = [0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0,
               S0, S1, A4]
    for sh in range(32):
        for g in garbage:
            if isinstance(g, int):
                load_const(a, T1, g)
                src = T1
            else:
                src = g
            a.emit(SLLIW(T0, src, sh))
            f.take()
            a.emit(SRLIW(T0, src, sh))
            f.take()
            a.emit(SRAIW(T0, src, sh))
            f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-shiftreg-sweep", "SLL/SRL/SRA/SLLW/SRLW/SRAW amounts 0..70 + 63/64/0xFFFFFFFF masks (W & 31)")
def g_shiftreg_sweep():
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 8)
    f.start()
    amts = list(range(0, 71)) + [0x3E, 0x3F, 0x40, 0x41, 0x7F, 0x80,
                                 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF]
    kinds = [SLL, SRL, SRA, SLLW, SRLW, SRAW]
    for amt in amts:
        load_const(a, T1, amt)
        for k in kinds:
            a.emit(k(T0, S0, T1))
            f.take()
            a.emit(k(T0, A4, T1))
            f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


LUI_SET = [0, 1, 2, 3, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF,
           0x1FFFF, 0x7FFFE, 0x7FFFF, 0x80000, 0x80001, 0xFFFE0, 0xFFFFE,
           0xFFFFF, 0xF0000, 0x0F000, 0x00F00, 0x000F0, 0x80000, 0xFFF80]


@guest("w-lui-sweep", "LUI 24 imm20 extremes incl 0x7FFFF/0x80000/0xFFFFF sign walls")
def g_lui_sweep():
    a = Asm(TEXT_BASE)
    seed_words(a)
    for imm in LUI_SET:
        a.emit(LUI(T0, imm))
        emit64(a, T0)
    a.emit(LUI(T0, 0xFFFFF), ADDI(T0, T0, -1))
    a.emit(XOR(T0, T0, S0))
    emit64(a, T0)
    a.emit(LUI(T0, 0x80000), XOR(T0, T0, S1))
    emit64(a, T0)
    exit0(a)
    return _mk_asm(a)


@guest("w-auipc-sweep", "AUIPC 24 imm20 extremes at several pcs; full-64 sum (no 32-bit truncation)")
def g_auipc_sweep():
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 6)
    f.start()
    # interleave far JALs so AUIPC runs at many distinct pcs
    for i, imm in enumerate(LUI_SET):
        a.emit(AUIPC(T0, imm))
        f.take()
        a.emit(AUIPC(T0, imm))
        a.emit(AUIPC(T1, 0))
        a.emit(SUB(T0, T0, T1))  # == sext(imm<<12), pc-independent
        f.take()
        if i % 3 == 0:
            a.jal(X0, f"hop{i}")
            a.label(f"hop{i}")
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("w-branch-matrix", "all 6 conditions x 24 operand pairs, taken AND not-taken (diamonds) + counters")
def g_branch_matrix():
    a = Asm(TEXT_BASE)
    seed_words(a)
    pairs = [
        (0, 0), (0, 1), (1, 0), (1, 1), (-1, 0), (0, -1), (-1, -1),
        (0x7FFFFFFFFFFFFFFF, 0x8000000000000000),
        (0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
        (0xFFFFFFFFFFFFFFFF, 0), (0, 0xFFFFFFFFFFFFFFFF),
        (0x7FFFFFFF, 0xFFFFFFFF80000000), (1, 0xFFFFFFFFFFFFFFFF),
        (0x8000000000000000, 0), (2, 1), (1, 2),
    ]
    regs = [(T3, T4)]
    a.emit(ADDI(T5, X0, 0))  # global taken counter
    for (u, v) in pairs:
        load_const(a, T3, u & MASK64)
        load_const(a, T4, v & MASK64)
        for f3 in (0, 1, 4, 5, 6, 7):
            tk, af = f"tk_{u&0xffff}_{v&0xffff}_{f3}", f"af_{u&0xffff}_{v&0xffff}_{f3}"
            a.branch(f3, T3, T4, tk)
            a.jal(X0, af)
            a.label(tk)
            a.emit(ADDI(T5, T5, 1))
            a.label(af)
    # seed-driven conditions (data-dependent, both outcomes exercised)
    for f3 in (0, 1, 4, 5, 6, 7):
        tk, af = f"stk{f3}", f"saf{f3}"
        a.branch(f3, S0, S1, tk)
        a.jal(X0, af)
        a.label(tk)
        a.emit(ADDI(T5, T5, 1))
        a.label(af)
    emit64(a, T5)
    a.emit(XOR(T5, T5, S0), ADD(T5, T5, A5))
    emit64(a, T5)
    exit0(a)
    return _mk_asm(a)


@guest("w-jal-extremes", "far JAL +124KB, far BACKWARD JAL -124KB, JALR imm -2048/-2047/2047 + &!1 odd base, chained hops")
def g_jal_extremes():
    labels = {}
    a = Asm(TEXT_BASE, labels)
    filler = bigcode_filler(31000)  # ~124KB of distinct dead code for far JALs
    seed_words(a)
    a.emit(XOR(T2, S0, S1))
    # forward far call: +124KB
    a.jal(RA, "farfwd")
    a.emit(ADD(T2, T2, T1))
    # JALR immediate sign edges on a computed base (la = LUI+ADDI, 2 words)
    a.la(T3, "jtab0")
    a.emit(ADDI(T3, T3, -2047))
    a.emit(JALR(RA, T3, 2047))      # imm +2047 (max) hits exactly
    a.emit(XOR(T2, T2, T1))
    a.la(T3, "jtab0")
    a.emit(ADDI(T3, T3, 1024), ADDI(T3, T3, 1024))
    a.emit(JALR(RA, T3, -2048))     # imm -2048 (min) hits exactly
    a.emit(ADD(T2, T2, T1))
    a.la(T3, "jtab0")
    a.emit(ADDI(T3, T3, 3))         # odd address...
    a.emit(JALR(RA, T3, -3))        # ...cleared by &!1 -> exact target
    a.emit(XOR(T2, T2, A4), ADD(T2, T2, A5))
    emit64(a, T2)
    exit0(a)
    a.label("farback")              # early: backward-JAL target region
    a.emit(XORI(T1, T2, 0x33), ADDI(T1, T1, 1))
    a.emit(JALR(X0, RA, 0))
    # dead distinct filler so far targets are really far
    a.emit(*filler)
    a.label("farfwd")
    a.emit(ADDI(T1, X0, 7), SLLI(T1, T1, 5), XORI(T1, T1, 0x5A))
    a.jal(X0, "farback")            # BACKWARD JAL ~-124KB (rd=x0)
    a.label("nearfwd")
    a.emit(ADDI(T1, X0, 3), ADD(T1, T1, S0))
    a.emit(JALR(X0, RA, 0))
    a.label("jtab0")
    a.emit(ADDI(T1, X0, 0x11), JALR(X0, RA, 0))
    return _mk_asm(a)


# ===========================================================================
# B. memory: every width, every parity, boundaries
# ===========================================================================


@guest("w-loadsign-256", "LB/LBU all 256 byte values; LH/LHU/LW/LWU/LD full aligned sweep (sign data)")
def g_loadsign_256():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, DATA_BASE)
    f = Folder(a, 8)
    f.start()
    for off in range(256):
        a.emit(ADDI(T3, T4, off))
        a.emit(LOAD(LB, T0, T3, 0))
        f.take()
        a.emit(LOAD(LBU, T0, T3, 0))
        f.take()
    for off in range(0, 255, 2):
        a.emit(ADDI(T3, T4, off))
        a.emit(LOAD(LH, T0, T3, 0))
        f.take()
        a.emit(LOAD(LHU, T0, T3, 0))
        f.take()
    for off in range(0, 253, 4):
        a.emit(ADDI(T3, T4, off))
        a.emit(LOAD(LW, T0, T3, 0))
        f.take()
        a.emit(LOAD(LWU, T0, T3, 0))
        f.take()
    for off in range(0, 249, 8):
        a.emit(ADDI(T3, T4, off))
        a.emit(LOAD(LD, T0, T3, 0))
        f.take()
    # negative immediates back from the middle
    load_const(a, T3, DATA_BASE + 128)
    for imm in (-128, -127, -126, -125, -124, -64, -8, -4, -2, -1, 0):
        a.emit(LOAD(LB, T0, T3, imm))
        f.take()
        a.emit(LOAD(LBU, T0, T3, imm))
        f.take()
    for imm in (-128, -64, -8, -4, -2, 0):
        a.emit(LOAD(LH, T0, T3, imm))
        f.take()
        a.emit(LOAD(LHU, T0, T3, imm))
        f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(DATA_BASE, bytes(range(256)), 256),
    ])


@guest("w-store-parity", "SB/SH/SW/SD at every offset parity incl buffer-tail, then LD/LB readback sweep")
def g_store_parity():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, DATA_BASE)
    a.emit(SD(T4, S0, 0), SD(T4, S1, 24), SD(T4, A4, 48), SD(T4, A5, 120))
    for off in range(0, 64):          # SB at every parity
        a.emit(ADDI(T3, T4, off))
        a.emit(SB(T3, S1, 0))
    for off in range(0, 64, 2):       # SH at every even parity
        a.emit(ADDI(T3, T4, off))
        a.emit(SH(T3, A4, 0))
    for off in range(0, 64, 4):
        a.emit(SW(T4, A5, off))
    for off in range(64, 128, 8):
        a.emit(SD(T4, S0, off))
    # stores whose last byte is the last byte of the initialized image
    a.emit(SB(T4, S1, 127))
    a.emit(SH(T4, A4, 126))
    a.emit(SW(T4, A5, 124))
    a.emit(SD(T4, S0, 120))
    f = Folder(a, 8)
    f.start()
    for off in range(0, 128, 8):
        a.emit(LOAD(LD, T0, T4, off))
        f.take()
    for off in (0, 1, 2, 3, 62, 63, 64, 65, 125, 126, 127):
        a.emit(ADDI(T3, T4, off))
        a.emit(LOAD(LB, T0, T3, 0))
        f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(DATA_BASE, data_bytes(128), 128),
    ])


@guest("w-mem-edge", "loads/stores at segment tails, BSS zero-fill reads, hole stores, unmapped low/high, 2^32-1 top byte")
def g_mem_edge():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, DATA_BASE)
    f = Folder(a, 8)
    f.start()
    # tail reads: last word/LH/LB of filesz, then BSS zero-fill beyond
    a.emit(LOAD(LD, T0, T4, 8))       # last initialized word
    f.take()
    a.emit(LOAD(LD, T0, T4, 64))      # BSS (zero)
    f.take()
    a.emit(LOAD(LD, T0, T4, 0x7F8))   # far BSS tail
    f.take()
    a.emit(ADDI(T3, T4, 15))
    a.emit(LOAD(LB, T0, T3, 0))       # last initialized byte
    f.take()
    # write/read at the last 8 bytes of BSS (memsz ends at DATA_BASE+0x800)
    a.emit(ADDI(T3, T4, 0x7F0 & 0x7FF))
    a.emit(ADDI(T3, T3, 0x7F8 - 0x7F0 - (0x7F8 - 0x7F0)))  # keep small imm math
    load_const(a, T3, DATA_BASE + 0x7F8)
    a.emit(SD(T3, S0, 0))
    a.emit(LOAD(LD, T0, T3, 0))
    f.take()
    # store crossing the filesz boundary into BSS (legal: memsz covers it)
    load_const(a, T3, DATA_BASE + 8)
    a.emit(SD(T3, S1, 0))
    a.emit(LOAD(LD, T0, T3, 0))
    f.take()
    # hole stores: unmapped-but-legal RAM below/above the segment
    load_const(a, T3, DATA_BASE + 0x10000)
    a.emit(SD(T3, A4, 0))
    a.emit(LOAD(LD, T0, T3, 0))
    f.take()
    a.emit(SH(T3, A5, 8), SW(T3, S0, 16))
    a.emit(LOAD(LD, T0, T3, 8))
    f.take()
    a.emit(LOAD(LWU, T0, T3, 16))
    f.take()
    # unmapped reads -> 0 (low, mid; LD only at 8-aligned addresses below the
    # 2^30-byte RAM model window — accesses at/above it are cleanly rejected)
    for addr in (0x0, 0x100, 0xFF8, 0xFFFF8, 0x10000000, 0x20000000):
        load_const(a, T3, addr)
        a.emit(LOAD(LD, T0, T3, 0))
        f.take()
    for addr in (0xFFF, 0xFFFFF, 0x3FFFFFF):
        load_const(a, T3, addr)
        a.emit(LOAD(LB, T0, T3, 0))
        f.take()
        a.emit(LOAD(LBU, T0, T3, 0))
        f.take()
    # top of the window: last aligned qword + top byte
    load_const(a, T3, 0x3FFFFFF8)
    a.emit(SD(T3, A4, 0))
    a.emit(LOAD(LD, T0, T3, 0))
    f.take()
    load_const(a, T3, 0x3FFFFFFF)
    a.emit(SB(T3, S1, 0))
    a.emit(LOAD(LBU, T0, T3, 0))
    f.take()
    a.emit(XOR(FOLD, FOLD, S0), ADD(FOLD, FOLD, A5))
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(DATA_BASE, data_bytes(16), 0x800),
    ])


@guest("w-mem-xrange", "loads at X-range addresses (Harvard zero fill) + independence from a same-offset D store")
def g_mem_xrange():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, TEXT_BASE)
    f = Folder(a, 6)
    f.start()
    a.emit(LOAD(LD, T0, T4, 0))       # code bytes live here — must read 0
    f.take()
    a.emit(LOAD(LW, T0, T4, 4))
    f.take()
    a.emit(ADDI(T3, T4, 1))
    a.emit(LOAD(LB, T0, T3, 0))
    f.take()
    # a data segment overlapping those very addresses reads its own bytes
    load_const(a, T5, DATA_BASE)
    a.emit(SD(T5, S0, 0), SD(T5, S1, 8))
    a.emit(LOAD(LD, T0, T5, 0))
    f.take()
    # after the store, X-range load still 0
    a.emit(LOAD(LD, T0, T4, 0))
    f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(DATA_BASE, data_bytes(16), 16),
    ])


@guest("f-highdata-2^32", "PT_LOAD ending exactly AT 2^32: RAM model window reject (clean nonzero, no OOM)")
def g_highdata():
    HI = 0xFFFF0000
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, HI)
    a.emit(LOAD(LD, T0, T4, 0))
    emit64(a, T0)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(HI, data_bytes(32, salt=0xE7), 0x10000, 4),
    ])


@guest("w-access-high", "runtime hole store/load roundtrips at 0x80000010 and 0x7FFFF800 (aliased but collision-free; proves green)")
def g_access_high():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, 0x80000010)
    a.emit(SD(T4, S0, 0), SH(T4, S1, 8))
    load_const(a, T5, 0x7FFFF800)
    a.emit(SD(T5, A4, 0), SB(T5, A5, 5))
    a.emit(LOAD(LD, T0, T4, 0), XOR(FOLD, S0, T0))
    a.emit(LOAD(LHU, T0, T4, 8), XOR(FOLD, FOLD, T0))
    a.emit(LOAD(LD, T0, T5, 0), XOR(FOLD, FOLD, T0))
    a.emit(ADDI(T2, T5, 5))
    a.emit(LOAD(LBU, T0, T2, 0), XOR(FOLD, FOLD, T0))
    a.emit(ADD(FOLD, FOLD, A5))
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


@guest("f-access-alias", "stores at 0x80000000 and 0xC0000000 (2^30 apart — alias the same RAM cell) -> clean reject")
def g_access_alias():
    a = Asm(TEXT_BASE)
    load_const(a, T4, 0x80000000)
    a.emit(SD(T4, T2, 0))
    load_const(a, T5, 0xC0000000)
    a.emit(SD(T5, T2, 0))
    exit0(a)
    return _mk_asm(a)


@guest("f-store-cell0", "nonzero store to RAM cell 0 (address 0..8) — the model's default port on non-memory rows -> clean reject")
def g_store_cell0():
    a = Asm(TEXT_BASE)
    read_word(a, 0, T2)
    load_const(a, T4, 4)
    a.emit(SW(T4, T2, 0))
    exit0(a)
    return _mk_asm(a)


@guest("w-odd-vaddr-d", "odd-vaddr data segment: byte ops at odd/even, aligned LH at odd+1, imm-offset loads")
def g_odd_vaddr_d():
    ODD = 0x20001
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, ODD)
    f = Folder(a, 6)
    f.start()
    for off in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9):
        a.emit(ADDI(T3, T4, off))
        a.emit(LOAD(LB, T0, T3, 0))
        f.take()
        a.emit(LOAD(LBU, T0, T3, 0))
        f.take()
    # absolute-aligned (not segment-aligned) halfword/word/qword
    load_const(a, T3, ODD + 1)
    a.emit(LOAD(LH, T0, T3, 0), LOAD(LHU, T0, T3, 0))
    f.take()
    load_const(a, T3, ODD + 3)
    a.emit(LOAD(LW, T0, T3, 0), LOAD(LWU, T0, T3, 0))
    f.take()
    load_const(a, T3, ODD + 7)
    a.emit(SD(T3, S0, 0), LOAD(LD, T0, T3, 0))
    f.take()
    # immediate-offset forms from the odd base
    a.emit(LOAD(LB, T0, T4, 15), LOAD(LBU, T0, T4, 16))
    f.take()
    a.emit(XOR(FOLD, FOLD, A4), ADD(FOLD, FOLD, A5))
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(ODD, data_bytes(32, salt=0x3B), 32, 1),
    ])


# ===========================================================================
# C. ECALL edges
# ===========================================================================


@guest("w-ecall2-all", "ECALL 2 at offsets 0..31 (straddling 24..31) + 32..2^32-1 edges")
def g_ecall2_all():
    a = Asm(TEXT_BASE)
    offs = list(range(0, 32)) + [32, 33, 40, 63, 100, 255, 4095, 65535,
                                 0xFFFFF7, 0xFFFFFF, 0x7FFFFFFF, 0x80000000,
                                 0xFFFFFFFA, 0xFFFFFFFF]
    for off in offs:
        read_word(a, off, T0)
        emit64(a, T0)
    a.emit(ADDI(A7, X0, 1), ECALL, ADDI(T0, A0, 0))
    emit64(a, T0)
    exit0(a)
    return _mk_asm(a)


@guest("w-ecall3-values", "ECALL 3 len 1..8 x value set (byte significance: low bytes only on small len)")
def g_ecall3_values():
    a = Asm(TEXT_BASE)
    vals = [0, 1, 0xFF, 0x100, 0xFFFF, 0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFFF,
            0x8000000000000000, 0x000000FFFFFF0000, 0x0102030405060708]
    seed_words(a)
    vals += [S0, S1]
    for v in vals:
        if isinstance(v, int):
            load_const(a, T0, v)
        else:
            a.emit(ADDI(T0, v, 0))
        for n in range(1, 9):
            emit_n(a, T0, n)
    exit0(a)
    return _mk_asm(a)


@guest("w-ecall-interleave", "ECALL 1/2/3 interleaved with junk in a2..a6 (only a0/a1/a7 read)")
def g_ecall_interleave():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, A2, 0xDEAD), load_const(a, A3, 0xBEEF)
    load_const(a, A5, 0xCAFEBABE)
    for i in range(8):
        a.emit(ADDI(A7, X0, 1), ECALL)             # a0 = 32
        emit64(a, A0)
        read_word(a, (i * 5) % 32, T0)
        emit64(a, T0)
        a.emit(ADDI(A7, X0, 3), ADDI(A0, T0, 0))   # len via a1 (junk elsewhere)
        a.emit(ADDI(A1, X0, (i % 8) + 1), ECALL)
        a.emit(XOR(S0, S0, S1), ADDI(S1, S1, 7))
    emit64(a, S0)
    exit0(a)
    return _mk_asm(a)


@guest("w-fence-nop", "FENCE executed between every op class (no-op semantics)")
def g_fence_nop():
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 4)
    f.start()
    for i in range(24):
        a.emit(FENCE)
        a.emit(ADDI(T0, S0, i - 12))
        f.take()
        a.emit(FENCE, FENCE)
        a.emit(XORI(T0, S1, ((i * 37) % 4000) - 2000))
        f.take()
        a.emit(FENCE)
        a.emit(SLLI(T0, A4, i % 64))
        f.take()
        a.emit(ADDI(T0, A5, 0), XOR(T0, T0, i))
        f.take()
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return _mk_asm(a)


# ===========================================================================
# D. PT_LOAD layout hostility
# ===========================================================================


@guest("w-layout-4x3d", "4 X + 3 D segments interleaved with gaps; entry mid X[1]; cross-segment calls; BSS tail")
def g_layout_4x3d():
    labels = {}
    segs_a = [Asm(0x10000, labels), Asm(0x18000, labels),
              Asm(0x24000, labels), Asm(0x30000, labels)]
    a, b, c, d = segs_a
    # entry lands inside segment b (a is dead prefix reached never)
    a.emit(NOP, NOP, ADDI(X0, X0, 0), NOP)  # never executed
    a.jal(X0, "gone")                        # dead jump target inside a
    a.label("gone")
    b.emit(ADDI(X0, X0, 0))
    seed_words(b)
    b.emit(XOR(FOLD, S0, S1))
    b.jal(RA, "cfn")
    b.emit(XOR(FOLD, FOLD, T0))
    b.jal(RA, "dfn")
    b.emit(XOR(FOLD, FOLD, T0), ADD(FOLD, FOLD, A4), ADD(FOLD, FOLD, A5))
    emit64(b, FOLD)
    exit0(b)
    c.label("cfn")
    load_const(c, T4, 0x20000)
    c.emit(LOAD(LD, T0, T4, 0), XOR(T0, T0, S0))
    c.emit(SD(T4, T0, 0x400))                 # into seg d0 BSS
    c.emit(LOAD(LD, T1, T4, 0x400), XOR(T0, T0, T1))
    load_const(c, T5, 0x28000)
    c.emit(LOAD(LWU, T1, T5, 4), XOR(T0, T0, T1))
    load_const(c, T5, 0x2C000)
    c.emit(SD(T5, S1, 0), LOAD(LD, T1, T5, 0), XOR(T0, T0, T1))
    c.emit(JALR(X0, RA, 0))
    d.label("dfn")
    d.emit(ADDI(T0, X0, 0x5A), SLLI(T0, T0, 8), XORI(T0, T0, 0x3C))
    d.emit(XOR(T0, T0, S1))
    d.emit(JALR(X0, RA, 0))
    for asm in segs_a:
        asm.scan()
    segs = [
        seg_x(0x10000, a.blob()),
        seg_x(0x18000, b.blob()),
        seg_x(0x24000, c.blob()),
        seg_x(0x30000, d.blob()),
        seg_d(0x20000, data_bytes(64), 0x800),
        seg_d(0x28000, data_bytes(32, salt=0x77), 32),
        seg_d(0x2C000, b"", 0x100),
    ]
    return build_elf2(0x18000 + 4, segs)


@guest("w-layout-entry-last", "entry directly inside the LAST of 3 X segments; earlier segments all dead")
def g_layout_entry_last():
    labels = {}
    a = Asm(0x10000, labels)
    b = Asm(0x14000, labels)
    c = Asm(0x18000, labels)
    a.emit(ADDI(X0, X0, 1), ADDI(X0, X0, 2))   # dead
    b.emit(ADDI(X0, X0, 3))                     # dead
    c.emit(ADDI(X0, X0, 0))
    seed_words(c)
    c.emit(XOR(FOLD, S0, S1), ADD(FOLD, FOLD, A4), XOR(FOLD, FOLD, A5))
    c.jal(RA, "helper")
    c.emit(XOR(FOLD, FOLD, T0))
    emit64(c, FOLD)
    exit0(c)
    b.label("helper")
    b.emit(ADDI(T0, X0, 0x42), XOR(T0, T0, S0), ADDI(T0, T0, -1))
    b.emit(JALR(X0, RA, 0))
    return build_elf2(0x18000, [
        seg_x(0x10000, a.blob()),
        seg_x(0x14000, b.blob()),
        seg_x(0x18000, c.blob()),
    ])


@guest("w-layout-ptnull", "PT_NULL phdr entries interleaved with PT_LOAD (skipped by loader+model)")
def g_layout_ptnull():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(XOR(FOLD, S0, S1), ADD(FOLD, FOLD, A4), XOR(FOLD, FOLD, A5))
    load_const(a, T4, DATA_BASE)
    a.emit(LOAD(LD, T0, T4, 0), XOR(FOLD, FOLD, T0))
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        (PT_NULL, 0x0, 0, b"", 0, 8),
        seg_x(TEXT_BASE, a.blob()),
        (PT_NULL, 0x50000, PF_R, b"\xEE" * 16, 16, 8),
        seg_d(DATA_BASE, data_bytes(32), 32),
        (PT_NULL, 0x0, 0, b"", 0, 8),
    ])


@guest("w-layout-gap-store", "store crossing a D-segment end into the gap (whole space is RAM); readback")
def g_layout_gap_store():
    G0 = 0x20000
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T4, G0 + 8)      # SD at seg end: bytes 8..15 straddle into gap
    a.emit(SD(T4, S0, 0))
    a.emit(LOAD(LD, T0, T4, 0))
    a.emit(XOR(FOLD, S0, S1), XOR(FOLD, FOLD, T0))
    load_const(a, T4, G0 + 0x100)  # deep gap store + readback
    a.emit(SD(T4, A4, 0), SW(T4, A5, 8), SH(T4, S0, 12), SB(T4, S1, 14))
    a.emit(LOAD(LD, T0, T4, 0), XOR(FOLD, FOLD, T0))
    a.emit(LOAD(LD, T0, T4, 8), XOR(FOLD, FOLD, T0))
    load_const(a, T4, G0 + 14)
    a.emit(LOAD(LBU, T0, T4, 0), XOR(FOLD, FOLD, T0))
    a.emit(ADD(FOLD, FOLD, A5))
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        seg_x(TEXT_BASE, a.blob()),
        seg_d(G0, data_bytes(8), 8),
        seg_d(G0 + 0x1000, data_bytes(16, salt=0x99), 16),
    ])


@guest("w-layout-dsegs-many", "6 small D segments, read each before write, write/readback each")
def g_layout_dsegs_many():
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 6)
    f.start()
    bases = [0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000]
    for i, base in enumerate(bases):
        load_const(a, T4, base)
        a.emit(LOAD(LD, T0, T4, 0))
        f.take()
        a.emit(LOAD(LWU, T0, T4, 4))
        f.take()
        a.emit(SD(T4, S0 if i % 2 else S1, 8))
        a.emit(LOAD(LD, T0, T4, 8))
        f.take()
    a.emit(XOR(FOLD, FOLD, A4), ADD(FOLD, FOLD, A5))
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    segs = [seg_x(TEXT_BASE, a.blob())]
    for i, base in enumerate(bases):
        segs.append(seg_d(base, data_bytes(16, salt=0x40 + i), 16))
    return build_elf2(TEXT_BASE, segs)


@guest("w-layout-bss-only", "BSS-only D segment (filesz 0): zero reads, write/readback at both ends")
def g_layout_bss_only():
    B = 0x40000
    a = Asm(TEXT_BASE)
    seed_words(a)
    f = Folder(a, 6)
    f.start()
    for off in (0, 8, 0x100, 0xFF8):
        load_const(a, T4, B + off)
        a.emit(LOAD(LD, T0, T4, 0))
        f.take()
    load_const(a, T4, B)
    a.emit(SD(T4, S0, 0), SD(T4, S1, 0xFF8))
    a.emit(LOAD(LD, T0, T4, 0))
    f.take()
    load_const(a, T4, B + 0xFF8)
    a.emit(LOAD(LD, T0, T4, 0))
    f.take()
    load_const(a, T4, B + 0x800)
    a.emit(SW(T4, A4, 0), LOAD(LWU, T0, T4, 0))
    f.take()
    a.emit(XOR(FOLD, FOLD, A5))
    f.flush()
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, a.blob()), seg_d(B, b"", 0x1000)])


@guest("w-layout-align-mix", "p_align 2/4/8 mix; entry 4-aligned in an align-2 segment")
def g_layout_align_mix():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(XOR(FOLD, S0, S1), ADD(FOLD, FOLD, A4), XOR(FOLD, FOLD, A5))
    emit64(a, FOLD)
    exit0(a)
    return build_elf2(TEXT_BASE, [
        (PT_LOAD, TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()), 2),
        (PT_LOAD, DATA_BASE, PF_R | PF_W, data_bytes(64), 64, 8),
        (PT_LOAD, DATA_BASE + 0x80, PF_R | PF_W, data_bytes(8, salt=0x11), 8, 2),
    ])


# ===========================================================================
# E. a_rom spread 2..16 (sqrt(2) filler sweep; dead code after exit)
# ===========================================================================

AROM_COUNTS = [0, 1, 2, 3, 4, 6, 8, 11, 16, 22, 32, 45, 64, 90, 128, 181,
               256, 362, 512, 724, 1024, 1448, 2048, 2896, 4096, 5793,
               8192, 11585, 16384, 23170, 32768]


def _arom_guest(count, salt):
    def build():
        a = Asm(TEXT_BASE)
        seed_words(a)
        a.emit(XOR(FOLD, S0, S1), ADD(FOLD, FOLD, A4), XOR(FOLD, FOLD, A5))
        for i in range(3):
            a.emit(SLLI(FOLD, FOLD, 7), XORI(FOLD, FOLD, salt + i),
                   SRLI(FOLD, FOLD, 5), ADDI(FOLD, FOLD, 1))
        emit64(a, FOLD)
        exit0(a)
        if count:
            a.emit(*bigcode_filler(count))
        return _mk_asm(a)
    return build


for _i, _c in enumerate(AROM_COUNTS):
    GUESTS[f"w-arom-{_c}"] = (_arom_guest(_c, 0x20 + _i),
                              f"a_rom bucket (dead filler={_c} distinct words)", "prove")


@guest("w-arom-min", "smallest legal guest: ADDI a7,93; ECALL — a_rom=2, retires 2, EMPTY output (T=8 pad)")
def g_arom_min():
    a = Asm(TEXT_BASE)
    a.emit(ADDI(A7, X0, 93), ECALL)
    return _mk_asm(a)


@guest("w-arom-t3", "3-instruction guest (a_rom=3), empty output")
def g_arom_t3():
    a = Asm(TEXT_BASE)
    a.emit(ADDI(T0, X0, 1), ADDI(A7, X0, 93), ECALL)
    return _mk_asm(a)


@guest("w-arom-t4", "5-instruction guest (a_rom~4): two ALU ops then halt, empty output")
def g_arom_t4():
    a = Asm(TEXT_BASE)
    a.emit(ADDI(T0, X0, 7), XORI(T0, T0, 0x11))
    a.emit(ADDI(A7, X0, 93), ADDI(A0, X0, 0), ECALL)
    return _mk_asm(a)


@guest("w-arom-t5", "9-instruction guest (a_rom~5): ALU fold + one 3-byte emit")
def g_arom_t5():
    a = Asm(TEXT_BASE)
    a.emit(ADDI(T0, X0, 0x2A), SLLI(T0, T0, 8), XORI(T0, T0, 0x33))
    a.emit(ADDI(A0, T0, 0), ADDI(A1, X0, 3), ADDI(A7, X0, 3), ECALL)
    a.emit(ADDI(A7, X0, 93), ADDI(A0, X0, 0), ECALL)
    return _mk_asm(a)


@guest("w-arom-t6", "21-instruction guest (a_rom=5): seed read + fold chain + emit + halt")
def g_arom_t6():
    a = Asm(TEXT_BASE)
    read_word(a, 0, T0)
    a.emit(ADDI(T1, T0, 0))
    for _ in range(3):
        a.emit(XORI(T1, T1, 0x3D), SLLI(T1, T1, 5), SRLI(T1, T1, 3))
    emit_n(a, T1, 8)
    exit0(a)
    return _mk_asm(a)


@guest("w-empty-out-tiny", "3-instruction guest, empty output, seed read then halt (T=8 pad + a_rom ~3)")
def g_empty_out_tiny():
    a = Asm(TEXT_BASE)
    read_word(a, 0, T0)
    a.emit(XOR(T0, T0, T0), ADDI(A7, X0, 93), ADDI(A0, X0, 0), ECALL)
    return _mk_asm(a)


# ===========================================================================
# F. halt-cycle sweep (T = next_pow2(retired).max(8) at every scale)
# ===========================================================================

HALT_NS = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 20, 24, 31,
           32, 33, 48, 63, 64, 65, 96, 127, 128, 129, 192, 255, 256, 257,
           384, 511, 512, 513, 768, 1023, 1024, 1025, 1536, 2047, 2048,
           2049, 3072, 4095, 4096]


def _tiny_halt(n):
    """Hand-tuned tiny guests for small n (2..24), verified against the model.

    Exact instruction counts: read_word=4, exit0=3, emit_n=4; body ops never
    touch a0/a1/a7 so a0 == 0 at the halting ECALL.
      n=2..5  : (n-2) ops + [ADDI a7,93; ECALL]
      n=6..7  : (n-3) ops + exit0
      n=8..10 : read + (n-7) ops + exit0
      n=11..14: read + (n-11) ops + emit_n + exit0
      n=15..24: read x2 + (n-15) ops + emit_n + exit0
    """
    a = Asm(TEXT_BASE)
    body_ops = [ADDI(T1, T0, 1), XORI(T1, T1, 0x2A), SLLI(T1, T1, 1),
                SRLI(T1, T1, 1), ADDI(T0, X0, 7)]
    if n <= 5:
        for i in range(n - 2):
            a.emit([ADDI(T0, X0, 1), ADDI(T1, T0, 0), XORI(T1, T1, 0x2A)][i % 3])
        a.emit(ADDI(A7, X0, 93), ECALL)
    elif n <= 7:
        for i in range(n - 3):
            a.emit(body_ops[i % len(body_ops)])
        exit0(a)
    elif n <= 10:
        read_word(a, 0, T0)
        for i in range(n - 7):
            a.emit(body_ops[i % len(body_ops)])
        exit0(a)
    elif n <= 14:
        read_word(a, 0, T0)
        for i in range(n - 11):
            a.emit(body_ops[i % len(body_ops)])
        emit_n(a, T0, 8)
        exit0(a)
    else:
        read_word(a, 0, T0)
        read_word(a, 8, T1)
        for i in range(n - 15):
            a.emit([XOR(T0, T0, T1), ADDI(T0, T0, 1), SLLI(T0, T0, 1),
                    XORI(T0, T0, 0x2A), SRLI(T0, T0, 1)][i % 5])
        emit_n(a, T0, 8)
        exit0(a)
    got = VM(_mk_asm(a), b"\0" * 32).run()[1]
    assert got == n, (got, n)
    return _mk_asm(a)


def _halt_guest(n):
    def build():
        if n <= 24:
            return _tiny_halt(n)
        return _mk_asm(_tune_halt(n))
    return build


for _n in HALT_NS:
    GUESTS[f"w-halt-{_n}"] = (_halt_guest(_n),
                              f"retires exactly {_n} (T=next_pow2.max(8) pad audit)", "prove")


# ===========================================================================
# G. chaos: seeded random legal programs (the hidden-generator analogue)
# ===========================================================================

R_OPS = [ADD, SUB, SLL, SLT, SLTU, XOR, SRL, SRA, OR, AND, ADDW, SUBW,
         SLLW, SRLW, SRAW]
I_OPS = [ADDI, SLTI, SLTIU, XORI, ORI, ANDI, ADDIW]
SCRATCH = 0x60000
SCRATCH_SZ = 0x800


def _rand_const(rng):
    choices = [0, 1, 2, 0xFF, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000,
               0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
               0xFFFFFFFFFFFFFFFF, rng.getrandbits(64), rng.getrandbits(32),
               rng.getrandbits(16), rng.getrandbits(8)]
    return rng.choice(choices)


def _chaos(seed):
    rng = random.Random(seed * 0x9E3779B97F4A7C15 + 12345)
    labels = {}
    nblk = rng.randint(10, 44)
    a = Asm(TEXT_BASE, labels)

    # safe registers: fold S2, link T1; chaos ALU may clobber anything else
    alu_dst = [T0, T2, T3, T4, T5, A0, A1, A2, A3, A4, A5, A6, A7, S0, S1, S3]

    seed_words(a, n=4, dsts=(S0, S1, A4, A5))
    a.emit(XOR(FOLD, S0, S1), XOR(FOLD, FOLD, A4), XOR(FOLD, FOLD, A5))

    def alu_block(k, avoid=()):
        for _ in range(k):
            kind = rng.random()
            dst = rng.choice([r for r in alu_dst if r not in avoid])
            if kind < 0.45:
                a.emit(rng.choice(R_OPS)(dst,
                                         rng.choice(alu_dst + [T1]),
                                         rng.choice(alu_dst + [T1])))
            elif kind < 0.8:
                a.emit(rng.choice(I_OPS)(dst,
                                         rng.choice(alu_dst + [T1]),
                                         rng.randrange(-2048, 2048)))
            elif kind < 0.87:
                sh = rng.choice([rng.randrange(64), 0, 1, 31, 32, 63])
                op = rng.choice([SLLI, SRLI, SRAI])
                a.emit(op(dst, rng.choice(alu_dst + [T1]), sh))
            elif kind < 0.94:
                sh = rng.choice([rng.randrange(32), 0, 1, 15, 31])
                op = rng.choice([SLLIW, SRLIW, SRAIW])
                a.emit(op(dst, rng.choice(alu_dst + [T1]), sh))
            else:
                load_const(a, dst, _rand_const(rng))

    def mem_block(k):
        base = rng.choice([SCRATCH, SCRATCH + 0x400, SCRATCH + 0x1000,
                           SCRATCH, DATA_BASE, DATA_BASE + 0x100])
        load_const(a, T3, base)
        for _ in range(k):
            w = rng.choice([1, 1, 2, 4, 8])
            off = rng.randrange(0, 0x380) & ~(w - 1)
            if rng.random() < 0.5:
                val = rng.choice([S0, S1, A4, A5, T0, T2])
                {1: SB, 2: SH, 4: SW, 8: SD}[w](T3, val, off)
            else:
                ld = rng.choice([LB, LBU] if w == 1 else
                                [LH, LHU] if w == 2 else
                                [LW, LWU] if w == 4 else [LD])
                a.emit(ADDI(T5, X0, 0))
                a.emit(LOAD(ld, T5, T3, off))
                a.emit(XOR(FOLD, FOLD, T5))

    def ecall_block(k):
        for _ in range(k):
            which = rng.random()
            if which < 0.2:
                a.emit(ADDI(A7, X0, 1), ECALL, ADDI(T5, A0, 0),
                       XOR(FOLD, FOLD, T5))
            elif which < 0.55:
                off = rng.choice([0, 8, 16, 24, rng.randrange(0, 32),
                                  rng.randrange(0, 40), 32, 31, 25])
                a.emit(ADDI(A7, X0, 2), ADDI(A0, X0, off), ECALL,
                       ADDI(T5, A0, 0), XOR(FOLD, FOLD, T5))
            else:
                src = rng.choice([S0, S1, A4, A5, T0])
                a.emit(ADDI(A0, src, 0), ADDI(A1, X0, rng.randrange(1, 9)),
                       ADDI(A7, X0, 3), ECALL)

    def diamond():
        # both arms converge; conditions data-dependent
        r1, r2 = rng.choice(alu_dst), rng.choice(alu_dst)
        f3 = rng.choice([0, 1, 4, 5, 6, 7])
        lab = f"c{seed}_{rng.randrange(1 << 30)}"
        a.branch(f3, r1, r2, lab + "t")
        a.jal(X0, lab + "f")
        a.label(lab + "t")
        alu_block(rng.randint(1, 4))
        a.jal(X0, lab + "j")
        a.label(lab + "f")
        alu_block(rng.randint(1, 4))
        a.label(lab + "j")

    def call():
        lab = f"fn{seed}_{rng.randrange(1 << 30)}"
        end = lab + "e"
        a.jal(T1, lab)
        alu_block(rng.randint(0, 3))     # runs after the return
        a.jal(X0, end)                   # skip over the out-of-line fn
        a.label(lab)
        for _ in range(rng.randint(1, 5)):
            # fn bodies only touch T0/T2/T3 (T1 holds the link)
            if rng.random() < 0.6:
                a.emit(rng.choice(R_OPS)(rng.choice([T0, T2, T3]),
                                         rng.choice([T0, T2, T3, S0, S1, A4, A5]),
                                         rng.choice([T0, T2, T3, S0, S1, A4, A5])))
            else:
                a.emit(rng.choice(I_OPS)(rng.choice([T0, T2, T3]),
                                         rng.choice([T0, T2, T3, S0, S1]),
                                         rng.randrange(-2048, 2048)))
        a.emit(XOR(T0, T0, S0), XOR(FOLD, FOLD, T0))
        a.emit(JALR(X0, T1, 0))
        a.label(end)

    def loop():
        lab = f"lp{seed}_{rng.randrange(1 << 30)}"
        load_const(a, T4, rng.randrange(1, 6))
        a.label(lab)
        alu_block(rng.randint(1, 3), avoid=(T4,))
        a.emit(ADDI(T4, T4, -1))
        a.branch(1, T4, X0, lab)

    for blk in range(nblk):
        which = rng.random()
        if which < 0.4:
            alu_block(rng.randint(3, 14))
        elif which < 0.62:
            mem_block(rng.randint(2, 9))
        elif which < 0.75:
            ecall_block(rng.randint(1, 4))
        elif which < 0.85:
            diamond()
        elif which < 0.93:
            call()
        else:
            loop()
        if rng.random() < 0.12:
            # skip the next block entirely (dead code with live encodings)
            a.jal(X0, f"sk{seed}_{blk}")
            alu_block(rng.randint(2, 6))
            a.label(f"sk{seed}_{blk}")

    a.emit(XOR(FOLD, FOLD, S0), ADD(FOLD, FOLD, A5))
    emit64(a, FOLD)
    emit_n(a, FOLD, rng.randrange(1, 9))
    exit0(a)
    dead = rng.choice([0, rng.randrange(1, 40), rng.randrange(100, 900),
                       rng.randrange(2000, 5000)])
    if dead:
        a.emit(*bigcode_filler(dead))

    dinit = bytes(rng.randrange(0, 256) for _ in range(rng.choice([0, 16, 64, 128])))
    segs = [seg_x(TEXT_BASE, a.blob()), seg_d(SCRATCH, dinit, 0x1800)]
    if rng.random() < 0.6:
        segs.append(seg_d(DATA_BASE,
                          bytes(rng.randrange(0, 256) for _ in range(0x180)),
                          rng.choice([0x180, 0x200, 0x400])))
    if rng.random() < 0.3:
        segs.append(seg_d(SCRATCH + 0x10000, b"", 0x100))
    return build_elf2(TEXT_BASE, segs)


for _s in range(1, 31):
    GUESTS[f"w-chaos-{_s:02d}"] = (
        (lambda s=_s: _chaos(s)),
        f"seeded random legal program #{_s} (ALU/mem/ecall/diamond/call/loop/dead blocks)",
        "prove")


# ===========================================================================
# H. must-FAULT guests (clean nonzero exit, no panic, no proof file)
# ===========================================================================

def _fault_halt():
    return words_blob([ADDI(A7, X0, 93), ADDI(A0, X0, 0), ECALL])


def _fault_guest(body_words, extra_segs=(), base=TEXT_BASE):
    def build():
        segs = [seg_x(base, words_blob(body_words) + _fault_halt())]
        segs += list(extra_segs)
        return build_elf2(base, segs)
    return build


GUESTS["f-mis-lh"] = (_fault_guest(
    [ADDI(T0, X0, 1), LOAD(LH, T1, T0, 0)]),
    "misaligned LH at odd address", "fault")
GUESTS["f-mis-lw"] = (_fault_guest(
    [ADDI(T0, X0, 2), LOAD(LW, T1, T0, 1)]),
    "misaligned LW", "fault")
GUESTS["f-mis-ld"] = (_fault_guest(
    [ADDI(T0, X0, 8), LOAD(LD, T1, T0, 4)]),
    "misaligned LD", "fault")
GUESTS["f-mis-sh"] = (_fault_guest(
    [ADDI(T0, X0, 1), SH(T0, T2, 0)], [seg_d(DATA_BASE, b"\x00" * 32, 32)]),
    "misaligned SH", "fault")
GUESTS["f-mis-sw"] = (_fault_guest(
    [ADDI(T0, X0, 1), SW(T0, T2, 2)], [seg_d(DATA_BASE, b"\x00" * 32, 32)]),
    "misaligned SW", "fault")
GUESTS["f-mis-sd"] = (_fault_guest(
    [ADDI(T0, X0, 4), SD(T0, T2, 0)], [seg_d(DATA_BASE, b"\x00" * 32, 32)]),
    "misaligned SD", "fault")
GUESTS["f-store-x"] = (_fault_guest(
    [LUI(T0, 0x10), SW(T0, T2, 0)]),
    "store into X segment (LUI base 0x10000 = TEXT_BASE)", "fault")


def _f_store_x_cross():
    XEND = TEXT_BASE + 0x100
    a = Asm(TEXT_BASE)
    load_const(a, T0, XEND)      # first byte in D, rest in X? X ends at XEND
    a.emit(SD(T0, T2, 0))        # XEND..XEND+7: D seg at XEND -> legal store
    load_const(a, T0, XEND - 4)  # last 4 bytes land inside X -> StoreToImem
    a.emit(SD(T0, T2, 0))
    exit0(a)
    segs = [seg_x(TEXT_BASE, a.blob()), seg_d(XEND, b"\x00" * 64, 64)]
    return build_elf2(TEXT_BASE, segs)


GUESTS["f-store-x-cross"] = (_f_store_x_cross,
                             "SD straddling the X/D boundary into X (last bytes hit imem)", "fault")
GUESTS["f-jalr-unaligned"] = (_fault_guest(
    [ADDI(T0, X0, 2), JALR(X0, T0, 0)]),
    "JALR to pc%4==2", "fault")
GUESTS["f-jalr-above-2^32"] = (_fault_guest(
    [LUI(T0, 0x80000)] + [i_type(0x67, 0, 0, T0, T0)]),
    "JALR to 0xffffffff_80000000 (>= 2^32)", "fault")
GUESTS["f-branch-unaligned"] = (_fault_guest(
    [b_type(0, 6, X0, X0)]),
    "BEQ to pc+6 (unaligned)", "fault")
GUESTS["f-jal-unaligned"] = (_fault_guest(
    [j_type(2, X0)]),
    "JAL to pc+2 (2 mod 4; J-type imm is even)", "fault")
GUESTS["f-ecall3-len0"] = (_fault_guest(
    [ADDI(A7, X0, 3), ADDI(A1, X0, 0), ECALL]),
    "ECALL 3 with a1=0", "fault")
GUESTS["f-ecall3-len9"] = (_fault_guest(
    [ADDI(A7, X0, 3), ADDI(A1, X0, 9), ECALL]),
    "ECALL 3 with a1=9", "fault")
GUESTS["f-ecall3-huge"] = (_fault_guest(
    [LUI(A1, 0x80000), ADDI(A7, X0, 3), ECALL]),
    "ECALL 3 with a1 huge", "fault")
GUESTS["f-ecall93-nonzero"] = (_fault_guest(
    [ADDI(A7, X0, 93), ADDI(A0, X0, 1), ECALL]),
    "ECALL 93 with a0=1", "fault")
GUESTS["f-ecall-a7-0"] = (_fault_guest(
    [ADDI(A7, X0, 0), ECALL]),
    "ECALL with a7=0", "fault")
GUESTS["f-ecall-a7-4"] = (_fault_guest(
    [ADDI(A7, X0, 4), ECALL]),
    "ECALL with a7=4", "fault")
GUESTS["f-ecall-a7-94"] = (_fault_guest(
    [ADDI(A7, X0, 94), ECALL]),
    "ECALL with a7=94", "fault")
GUESTS["f-ebreak"] = (_fault_guest(
    [EBREAK]),
    "EBREAK", "fault")
GUESTS["f-decode-bad"] = (_fault_guest(
    [0xFFFFFFFF]),
    "undecodable word 0xffffffff executed", "fault")
GUESTS["f-decode-m-ext"] = (_fault_guest(
    [r_type(0x33, 0, 1, T0, S0, S1)]),
    "M-extension MUL encoding executed (must be rejected)", "fault")
GUESTS["f-fetch-oob"] = (
    lambda: build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, words_blob(
        [ADDI(T0, X0, 1), ADDI(T1, X0, 2)]))]),
    "execution runs off the X segment end (fetch outside imem)", "fault")
GUESTS["f-entry-unaligned"] = (
    lambda: build_elf2(TEXT_BASE + 2, [seg_x(TEXT_BASE, words_blob(
        [ADDI(A7, X0, 93), ECALL]))]),
    "e_entry 4-unaligned (loader/first-fetch reject)", "fault")
GUESTS["f-entry-outside"] = (
    lambda: build_elf2(0x90000, [seg_x(TEXT_BASE, words_blob(
        [ADDI(A7, X0, 93), ECALL]))]),
    "e_entry outside every X segment", "fault")
GUESTS["f-load-straddle-xseg-end"] = (
    lambda: build_elf2(
        TEXT_BASE,
        [seg_x(TEXT_BASE, words_blob(
            [ADDI(T0, X0, 10), JALR(X0, T0, 0), NOP, NOP]))]),
    "JALR into a gap between X segments (fetch outside)", "fault")
# v6-battery tiny-ELF probe finds (2026-10-21): control flow entering the
# TRAILING ZERO PADDING of an X segment. The expansion maps the trailing
# all-zero run to one canonical PAD row; the micro executor used to
# `unreachable!()` there and ABORT magnetar-prove. Minimizers committed at
# guests/repro/pad-entry.elf (120 B) and guests/repro/pad-jump.elf (124 B).
GUESTS["f-pad-entry"] = (
    lambda: build_elf2(
        TEXT_BASE,
        [(PT_LOAD, TEXT_BASE, PF_X | PF_R, b"", 4, 4)]),
    "entry executes the canonical PAD row (whole X segment = trailing zero "
    "padding; prove must clean-reject, never panic)", "fault")
GUESTS["f-pad-jump"] = (
    lambda: build_elf2(
        TEXT_BASE,
        [(PT_LOAD, TEXT_BASE, PF_X | PF_R, words_blob([j_type(12, X0)]), 64, 4)]),
    "live JAL jumps into the trailing zero padding of the X segment "
    "(prove must clean-reject, never panic)", "fault")


# ===========================================================================
# CLI
# ===========================================================================


def cmd_gen(outdir):
    os.makedirs(outdir, exist_ok=True)
    seed = bytes.fromhex("1f8303d9c0a51e77aa044be2379fd6c5"
                         "3bd2f51908f22accf5b9143d5f40b6e2")
    rows = []
    for name, (fn, covers, kind) in GUESTS.items():
        elf = fn()
        with open(os.path.join(outdir, name + ".elf"), "wb") as fh:
            fh.write(elf)
        retired = "-"
        if kind == "prove":
            out, retired = VM(elf, seed).run()  # must halt in the model
        rows.append((name, kind, len(elf), retired, covers))
        print(f"{name}\t{kind}\t{len(elf)}\t{retired}\t{covers}")


def cmd_expect(elf_path, seedhex):
    seed = bytes.fromhex(seedhex)
    assert len(seed) == 32
    elf = open(elf_path, "rb").read()
    out, retired = VM(elf, seed).run()
    print(out.hex() + " " + str(retired))


def cmd_list():
    for name, (_fn, covers, kind) in GUESTS.items():
        print(f"{name}\t{kind}\t{covers}")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "gen":
        cmd_gen(sys.argv[2])
    elif cmd == "expect":
        cmd_expect(sys.argv[2], sys.argv[3])
    elif cmd == "list":
        cmd_list()
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
