#!/usr/bin/env python3
"""gencorpus.py — edge-case-directed RV64I corpus generator (hunt battery).

Emits tiny hand-assembled RV64I ELF64 guests per the Guest execution ABI,
covering every RV64I base instruction with boundary operands, ECALL
corners, sub-word memory routing, control-flow edges (JALR bit-clearing,
branch range), workload-arithmetic edges (fibonacci/pointer-chase/
binary-search/radix-sort/varint/hot-cell/stream-copy from the seed), and
seeded random ALU/memory fuzz. Expected behavior is computed by refint.py
(the clean-room reference) and recorded in manifest.json.

The manifest separates VALID programs (halt; safe to preprocess+prove+
verify) from FAULT programs (expected to fault; used only for the
refint-vs-rvrun cross-check, never proven).

Operand convention in builders: python ints are immediate constants;
the strings "SA","SB","SC","SD" mean the registers holding seed words.

Usage: gencorpus.py OUT_DIR   (writes OUT_DIR/{*.elf,manifest.json})
"""

import hashlib
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refint  # noqa: E402

MASK64 = (1 << 64) - 1
CODE_BASE = 0x1000
DATA_BASE = 0x100000  # fixed, far above any generated code

# registers
X0, RA, SP = 0, 1, 2
A0, A1, A7 = 10, 11, 17
SA, SB, SC, SD = 8, 9, 18, 19  # seed words a,b,c,d (never clobbered)
T6 = 31  # li scratch
T0, T1, T2, T3, T4, T5 = 5, 6, 7, 25, 26, 27
REGNAME = {"SA": SA, "SB": SB, "SC": SC, "SD": SD}

MAX = MASK64
MIN = 1 << 63
EDGE_VALS = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF,
             0x80000000, 0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF, MIN, MAX,
             0x4000_0000_0000_0000]


class Asm:
    def __init__(self):
        self.words = []
        self.labels = {}
        self.fixups = []  # (index, kind, target_label)

    def label(self, name):
        assert name not in self.labels, "duplicate label " + name
        self.labels[name] = len(self.words)

    def raw(self, w):
        self.words.append(w & 0xFFFFFFFF)

    def enc_r(self, f7, rs2, rs1, f3, rd, op):
        self.raw((f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op)

    def enc_i(self, imm, rs1, f3, rd, op):
        self.raw(((imm & 0xFFF) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op)

    def enc_s(self, imm, rs2, rs1, f3, op):
        imm &= 0xFFF
        self.raw(((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
                 ((imm & 0x1F) << 7) | op)

    # basics
    def addi(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 0, rd, 0x13)

    def mv(self, rd, rs):
        self.addi(rd, rs, 0)

    def nop(self):
        self.addi(X0, X0, 0)

    def lui(self, rd, imm20):
        self.raw(((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x37)

    def auipc(self, rd, imm20):
        self.raw(((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x17)

    def _load16(self, r, c):
        """r = c for c in [0, 0xffff], exact zero-extension, <= 2 instrs."""
        assert 0 <= c <= 0xFFFF
        if c < 0x800:
            self.addi(r, X0, c)
        else:
            lo12 = c & 0xFFF
            s = lo12 - 0x1000 if lo12 >= 0x800 else lo12
            h = ((c - s) >> 12) & 0xFFFFF  # in [1, 0x10]: never sign bit
            self.lui(r, h)
            self.addi(r, r, s)

    def li(self, rd, v):
        """rd = v (u64), exact, via 16-bit chunks. Clobbers T6."""
        v &= MASK64
        chunks = [(v >> 48) & 0xFFFF, (v >> 32) & 0xFFFF, (v >> 16) & 0xFFFF,
                  v & 0xFFFF]
        first = True
        for c in chunks:
            if first:
                self._load16(rd, c)
                first = False
            else:
                self.slli(rd, rd, 16)
                if c:
                    self._load16(T6, c)
                    self.oring(rd, rd, T6)

    def load_operand(self, rd, x):
        """x: int constant, or 'SA'/'SB'/'SC'/'SD' seed-register marker."""
        if isinstance(x, str):
            self.mv(rd, REGNAME[x])
        else:
            self.li(rd, x)

    def la(self, rd, label):
        """rd = absolute address of label (forward refs OK)."""
        # auipc rd, %pcrel_hi ; addi rd, rd, %pcrel_lo — patched in finish()
        self.fixups.append((len(self.words), "la", label))
        self.auipc(rd, 0)
        self.addi(rd, rd, 0)

    # OP / OP-IMM
    def add(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 0, rd, 0x33)

    def sub(self, rd, rs1, rs2):
        self.enc_r(0x20, rs2, rs1, 0, rd, 0x33)

    def sll(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 1, rd, 0x33)

    def slt(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 2, rd, 0x33)

    def sltu(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 3, rd, 0x33)

    def xoring(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 4, rd, 0x33)

    def srl(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 5, rd, 0x33)

    def sra(self, rd, rs1, rs2):
        self.enc_r(0x20, rs2, rs1, 5, rd, 0x33)

    def oring(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 6, rd, 0x33)

    def anding(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 7, rd, 0x33)

    def slti(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 2, rd, 0x13)

    def sltiu(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 3, rd, 0x13)

    def xori(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 4, rd, 0x13)

    def ori(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 6, rd, 0x13)

    def andi(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 7, rd, 0x13)

    def slli(self, rd, rs1, sh):
        assert 0 <= sh <= 63
        self.enc_i(sh, rs1, 1, rd, 0x13)

    def srli(self, rd, rs1, sh):
        assert 0 <= sh <= 63
        self.enc_i(sh, rs1, 5, rd, 0x13)

    def srai(self, rd, rs1, sh):
        assert 0 <= sh <= 63
        self.enc_i(0x400 | sh, rs1, 5, rd, 0x13)

    # 32-bit word ops
    def addiw(self, rd, rs1, imm):
        self.enc_i(imm, rs1, 0, rd, 0x1B)

    def slliw(self, rd, rs1, sh):
        assert 0 <= sh <= 31
        self.enc_i(sh, rs1, 1, rd, 0x1B)

    def srliw(self, rd, rs1, sh):
        assert 0 <= sh <= 31
        self.enc_i(sh, rs1, 5, rd, 0x1B)

    def sraiw(self, rd, rs1, sh):
        assert 0 <= sh <= 31
        self.enc_i(0x400 | sh, rs1, 5, rd, 0x1B)

    def addw(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 0, rd, 0x3B)

    def subw(self, rd, rs1, rs2):
        self.enc_r(0x20, rs2, rs1, 0, rd, 0x3B)

    def sllw(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 1, rd, 0x3B)

    def srlw(self, rd, rs1, rs2):
        self.enc_r(0x00, rs2, rs1, 5, rd, 0x3B)

    def sraw(self, rd, rs1, rs2):
        self.enc_r(0x20, rs2, rs1, 5, rd, 0x3B)

    # memory
    def _load(self, f3, rd, rs1, imm):
        self.enc_i(imm, rs1, f3, rd, 0x03)

    def lb(self, rd, rs1, imm):
        self._load(0, rd, rs1, imm)

    def lh(self, rd, rs1, imm):
        self._load(1, rd, rs1, imm)

    def lw(self, rd, rs1, imm):
        self._load(2, rd, rs1, imm)

    def ld(self, rd, rs1, imm):
        self._load(3, rd, rs1, imm)

    def lbu(self, rd, rs1, imm):
        self._load(4, rd, rs1, imm)

    def lhu(self, rd, rs1, imm):
        self._load(5, rd, rs1, imm)

    def lwu(self, rd, rs1, imm):
        self._load(6, rd, rs1, imm)

    def _store(self, f3, rs2, rs1, imm):
        self.enc_s(imm, rs2, rs1, f3, 0x23)

    def sb(self, rs2, rs1, imm):
        self._store(0, rs2, rs1, imm)

    def sh(self, rs2, rs1, imm):
        self._store(1, rs2, rs1, imm)

    def sw(self, rs2, rs1, imm):
        self._store(2, rs2, rs1, imm)

    def sd(self, rs2, rs1, imm):
        self._store(3, rs2, rs1, imm)

    # control flow
    def jal(self, rd, label):
        self.fixups.append((len(self.words), "j", label))
        self.raw((rd << 7) | 0x6F)

    def jalr(self, rd, rs1, imm=0):
        self.enc_i(imm, rs1, 0, rd, 0x67)

    def _branch(self, f3, rs1, rs2, label):
        self.fixups.append((len(self.words), "b", label))
        self.raw((rs2 << 20) | (rs1 << 15) | (f3 << 12) | 0x63)

    def beq(self, rs1, rs2, label):
        self._branch(0, rs1, rs2, label)

    def bne(self, rs1, rs2, label):
        self._branch(1, rs1, rs2, label)

    def blt(self, rs1, rs2, label):
        self._branch(4, rs1, rs2, label)

    def bge(self, rs1, rs2, label):
        self._branch(5, rs1, rs2, label)

    def bltu(self, rs1, rs2, label):
        self._branch(6, rs1, rs2, label)

    def bgeu(self, rs1, rs2, label):
        self._branch(7, rs1, rs2, label)

    def fence(self):
        self.raw(0x0FF0000F)

    def ecall(self):
        self.raw(0x00000073)

    def ebreak(self):
        self.raw(0x00100073)

    def finish(self):
        words = list(self.words)
        for idx, kind, target in self.fixups:
            w = words[idx]
            if kind == "la":
                # patch auipc(+hi) / addi(+lo) pair relative to the auipc
                delta = 4 * (self.labels[target] - idx)
                hi = (delta + 0x800) >> 12  # arithmetic (floor) shift
                lo = delta - (hi << 12)
                assert -0x80000 <= hi <= 0x7FFFF and -0x800 <= lo <= 0x7FF
                w0 = words[idx]
                words[idx] = (w0 & 0xFFF) | ((hi & 0xFFFFF) << 12)
                w1 = words[idx + 1]
                words[idx + 1] = (w1 & 0xFFFFF) | ((lo & 0xFFF) << 20)
                continue
            off = (self.labels[target] - idx) * 4
            if kind == "j":
                assert -(1 << 20) <= off < (1 << 20), "jal out of range"
                off &= 0x1FFFFF
                words[idx] = w | (((off >> 20) & 1) << 31) | \
                    (((off >> 1) & 0x3FF) << 21) | (((off >> 11) & 1) << 20) | \
                    (((off >> 12) & 0xFF) << 12)
            else:
                assert -4096 <= off <= 4094, "branch out of range"
                off &= 0x1FFF
                words[idx] = w | (((off >> 12) & 1) << 31) | \
                    (((off >> 5) & 0x3F) << 25) | (((off >> 1) & 0xF) << 8) | \
                    (((off >> 11) & 1) << 7)
        return words

    # ---- helpers used by program builders ----
    def read_seed(self):
        """SA,SB,SC,SD = seed words a,b,c,d (offsets 0,8,16,24)."""
        for reg, off in ((SA, 0), (SB, 8), (SC, 16), (SD, 24)):
            self.addi(A0, X0, off)
            self.addi(A7, X0, 2)
            self.ecall()
            self.mv(reg, A0)

    def emit_n(self, reg, n):
        self.mv(A0, reg)
        self.li(A1, n)
        self.addi(A7, X0, 3)
        self.ecall()

    def emit64(self, reg):
        self.emit_n(reg, 8)

    def halt(self):
        self.addi(A0, X0, 0)
        self.addi(A7, X0, 93)
        self.ecall()


def make_elf(asm, data=b"", bss=0):
    """Serialize to a clean RV64I ELF64 ET_EXEC per the guest execution ABI."""
    words = asm.finish()
    code = b"".join(struct.pack("<I", w) for w in words)
    assert len(code) + CODE_BASE < DATA_BASE, "code grew past DATA_BASE"
    segs = [dict(flags=5, vaddr=CODE_BASE, off=0x1000, filesz=len(code),
                 memsz=len(code))]  # R+X
    body = [None, code]
    if data or bss:
        doff = (0x1000 + len(code) + 0xFFF) & ~0xFFF
        body.append(b"\x00" * (doff - 0x1000 - len(code)))
        body.append(data)
        segs.append(dict(flags=6, vaddr=DATA_BASE, off=doff, filesz=len(data),
                         memsz=len(data) + bss))  # R+W
    phnum = len(segs)
    e_entry = CODE_BASE + 4 * asm.labels["__start"]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 243, 1, e_entry, 64, 0, 0,
                               64, 56, phnum, 0, 0, 0)
    phdrs = b""
    for s in segs:
        phdrs += struct.pack("<IIQQQQQQ", 1, s["flags"], s["off"], s["vaddr"],
                             s["vaddr"], s["filesz"], s["memsz"], 0x1000)
    head = ehdr + phdrs
    assert len(head) <= 0x1000
    body[0] = head + b"\x00" * (0x1000 - len(head))
    return b"".join(body)


class Prog:
    def __init__(self, name, category, asm, data=b"", bss=0, expect=None,
                 loose=False):
        self.name, self.category, self.asm = name, category, asm
        self.data, self.bss, self.expect, self.loose = data, bss, expect, loose
        self.valid = expect is None


def halt_prog(name, category, build, data=b"", bss=0, loose=False):
    a = Asm()
    a.label("__start")
    build(a)
    a.halt()
    return Prog(name, category, a, data, bss, None, loose)


def fault_prog(name, category, build, expect_why, data=b"", bss=0):
    a = Asm()
    a.label("__start")
    build(a)
    a.halt()
    return Prog(name, category, a, data, bss, expect_why)


def binop_edge(name, opfn):
    """opfn(a, rd, rs1, rs2) over boundary pairs; emits all results."""
    def build(a):
        a.read_seed()
        pairs = [(0, 0), (0, 1), (1, 0), (1, 1), (MAX, MAX), (MAX, 1),
                 (1, MAX), (MIN, 1), (1, MIN), (MIN, MAX), (MAX, MIN),
                 (MIN, MIN), (0x7FFFFFFF, 1), (0xFFFFFFFF, 1),
                 (0x100000000, 0x100000000), (0x7FFFFFFFFFFFFFFF, 1),
                 ("SB", "SC"), ("SC", "SB"), ("SA", 0), (0, "SD")]
        for x, y in pairs:
            a.load_operand(T0, x)
            a.load_operand(T1, y)
            opfn(a, T2, T0, T1)
            a.emit64(T2)
        a.emit64(SB)
        a.emit64(SC)
    return halt_prog(name, "alu", build)


def build_programs():
    P = []

    # ---------- ALU register-form edges ----------
    P.append(binop_edge("add-edge", lambda a, rd, x, y: a.add(rd, x, y)))
    P.append(binop_edge("sub-edge", lambda a, rd, x, y: a.sub(rd, x, y)))
    P.append(binop_edge("sll-edge", lambda a, rd, x, y: a.sll(rd, x, y)))
    P.append(binop_edge("slt-edge", lambda a, rd, x, y: a.slt(rd, x, y)))
    P.append(binop_edge("sltu-edge", lambda a, rd, x, y: a.sltu(rd, x, y)))
    P.append(binop_edge("xor-edge", lambda a, rd, x, y: a.xoring(rd, x, y)))
    P.append(binop_edge("srl-edge", lambda a, rd, x, y: a.srl(rd, x, y)))
    P.append(binop_edge("sra-edge", lambda a, rd, x, y: a.sra(rd, x, y)))
    P.append(binop_edge("or-edge", lambda a, rd, x, y: a.oring(rd, x, y)))
    P.append(binop_edge("and-edge", lambda a, rd, x, y: a.anding(rd, x, y)))
    P.append(binop_edge("addw-edge", lambda a, rd, x, y: a.addw(rd, x, y)))
    P.append(binop_edge("subw-edge", lambda a, rd, x, y: a.subw(rd, x, y)))
    P.append(binop_edge("sllw-edge", lambda a, rd, x, y: a.sllw(rd, x, y)))
    P.append(binop_edge("srlw-edge", lambda a, rd, x, y: a.srlw(rd, x, y)))
    P.append(binop_edge("sraw-edge", lambda a, rd, x, y: a.sraw(rd, x, y)))

    def shift_mask_build(a):
        """Register-form shift masking: rs2 raw 0..65, MAX and seed b."""
        a.read_seed()
        for sh in [0, 1, 31, 32, 33, 63, 64, 65, MAX, "SB"]:
            a.li(T0, 0xDEADBEEFCAFEBABE)
            a.load_operand(T1, sh)
            a.sll(T2, T0, T1)
            a.emit64(T2)
            a.srl(T3, T0, T1)
            a.emit64(T3)
            a.sra(T4, T0, T1)
            a.emit64(T4)
            a.sllw(T2, T0, T1)
            a.emit64(T2)
            a.srlw(T3, T0, T1)
            a.emit64(T3)
            a.sraw(T4, T0, T1)
            a.emit64(T4)
    P.append(halt_prog("shift-mask-edge", "alu", shift_mask_build))

    # ---------- OP-IMM edges ----------
    def imm_edge(name, immfn, imms=(-2048, -1, 0, 1, 2047)):
        def build(a):
            a.read_seed()
            for base in [0, 1, MAX, MIN, 0xF0F0F0F0F0F0F0F0, "SB"]:
                a.load_operand(T0, base)
                for imm in imms:
                    immfn(a, T2, T0, imm)
                    a.emit64(T2)
        return halt_prog(name, "alu", build)

    P.append(imm_edge("addi-edge", lambda a, rd, r, i: a.addi(rd, r, i)))
    P.append(imm_edge("slti-edge", lambda a, rd, r, i: a.slti(rd, r, i)))
    P.append(imm_edge("sltiu-edge", lambda a, rd, r, i: a.sltiu(rd, r, i)))
    P.append(imm_edge("xori-edge", lambda a, rd, r, i: a.xori(rd, r, i)))
    P.append(imm_edge("ori-edge", lambda a, rd, r, i: a.ori(rd, r, i)))
    P.append(imm_edge("andi-edge", lambda a, rd, r, i: a.andi(rd, r, i)))
    P.append(imm_edge("addiw-edge", lambda a, rd, r, i: a.addiw(rd, r, i)))

    def shiftimm_edge(name, fn, shams):
        def build(a):
            a.read_seed()
            for base in [1, 0xFF, 0xFFFFFFFF, MAX, MIN, 0x123456789ABCDEF,
                         "SB"]:
                a.load_operand(T0, base)
                for sh in shams:
                    fn(a, T2, T0, sh)
                    a.emit64(T2)
        return halt_prog(name, "alu", build)

    P.append(shiftimm_edge("slli-edge", lambda a, rd, r, s: a.slli(rd, r, s),
                           [0, 1, 15, 31, 32, 63]))
    P.append(shiftimm_edge("srli-edge", lambda a, rd, r, s: a.srli(rd, r, s),
                           [0, 1, 15, 31, 32, 63]))
    P.append(shiftimm_edge("srai-edge", lambda a, rd, r, s: a.srai(rd, r, s),
                           [0, 1, 15, 31, 32, 63]))
    P.append(shiftimm_edge("slliw-edge", lambda a, rd, r, s: a.slliw(rd, r, s),
                           [0, 1, 15, 31]))
    P.append(shiftimm_edge("srliw-edge", lambda a, rd, r, s: a.srliw(rd, r, s),
                           [0, 1, 15, 31]))
    P.append(shiftimm_edge("sraiw-edge", lambda a, rd, r, s: a.sraiw(rd, r, s),
                           [0, 1, 15, 31]))

    def lui_build(a):
        for imm in [0x00000, 0x00001, 0x0007F, 0x00800, 0x07FFF, 0x08000,
                    0x7FFFF, 0x80000, 0xFFFFF, 0xDEADB, 0x12345]:
            a.lui(T0, imm)
            a.emit64(T0)
    P.append(halt_prog("lui-edge", "alu", lui_build))

    def auipc_build(a):
        for imm in [0x00000, 0x00001, 0x7FFFF, 0x80000, 0xFFFFF]:
            a.auipc(T0, imm)
            a.emit64(T0)
        a.auipc(T1, 0)
        a.emit64(T1)
    P.append(halt_prog("auipc-edge", "alu", auipc_build))

    def x0_build(a):
        a.addi(X0, X0, 5)
        a.emit64(X0)  # 0
        a.li(T0, 7)
        a.add(X0, T0, T0)
        a.emit64(X0)  # 0
        a.addi(T1, X0, 0)
        a.emit64(T1)  # 0
        a.li(T1, 0xBEEF)
        a.slli(X0, T1, 8)
        a.emit64(X0)  # 0
        a.li(T2, 0x1234)
        a.sll(T3, T2, X0)  # shift amount x0 -> 0
        a.emit64(T3)  # 0x1234
        a.sltu(T3, X0, T2)
        a.emit64(T3)  # 1
        a.slt(T3, X0, T2)
        a.emit64(T3)  # 1
        a.li(T4, MIN)
        a.slt(T3, X0, T4)
        a.emit64(T3)  # 0 < -2^63 signed: false -> 0
        a.li(T0, DATA_BASE)
        a.sw(X0, T0, 0)
        a.lw(T1, T0, 0)
        a.emit64(T1)  # 0
        a.li(T2, 0x11)
        a.beq(X0, X0, "xok")
        a.li(T2, 0x22)  # poison (skipped)
        a.label("xok")
        a.emit64(T2)  # 0x11
    P.append(halt_prog("x0-edge", "alu", x0_build, data=b"\x00" * 64))

    # ---------- memory ----------
    def load_zero_build(a):
        for addr in [0x0, 0x8, 0x100, 0xFF8, 0x7FF00000, 0xFFFFFFF8]:
            a.li(T0, addr)
            a.ld(T1, T0, 0)
            a.emit64(T1)
            a.lw(T1, T0, 0)
            a.emit64(T1)
            a.lb(T1, T0, 0)
            a.emit64(T1)
            a.lbu(T1, T0, 7)
            a.emit64(T1)
            a.lh(T1, T0, 0)
            a.emit64(T1)
            a.lhu(T1, T0, 6)
            a.emit64(T1)
            a.lwu(T1, T0, 0)
            a.emit64(T1)
        a.li(T0, 0xFFFFFFF8)
        a.ld(T1, T0, 0)
        a.emit64(T1)
        a.sd(T1, T0, 0)
        a.ld(T2, T0, 0)
        a.emit64(T2)
    P.append(halt_prog("load-zero-edge", "mem", load_zero_build))

    def store_load_matrix_build(a):
        """Each store width x in-window offset: init window, store pattern,
        reload window. Exercises sub-word lane routing both directions."""
        a.read_seed()
        a.li(T5, DATA_BASE)
        cases = [(1, 0xAB, 0), (1, 0xAB, 1), (1, 0xAB, 2), (1, 0xAB, 3),
                 (1, 0xAB, 4), (1, 0xAB, 5), (1, 0xAB, 6), (1, 0xAB, 7),
                 (2, 0xBEEF, 0), (2, 0xBEEF, 2), (2, 0xBEEF, 4), (2, 0xBEEF, 6),
                 (4, 0xDEADBEEF, 0), (4, 0xDEADBEEF, 4),
                 (8, 0xCAFEBABE12345678, 0)]
        slot = 0
        for w, pat, off in cases:
            a.li(T0, slot * 8)
            a.add(T0, T5, T0)
            a.li(T1, 0x1122334455667788)
            a.sd(T1, T0, 0)
            a.li(T2, pat)
            if w == 1:
                a.sb(T2, T0, off)
            elif w == 2:
                a.sh(T2, T0, off)
            elif w == 4:
                a.sw(T2, T0, off)
            else:
                a.sd(T2, T0, off)
            a.ld(T3, T0, 0)
            a.emit64(T3)
            slot += 1
        for w, off in [(1, 3), (2, 2), (4, 4)]:
            a.li(T0, slot * 8)
            a.add(T0, T5, T0)
            a.li(T1, 0x1122334455667788)
            a.sd(T1, T0, 0)
            if w == 1:
                a.sb(SB, T0, off)
            elif w == 2:
                a.sh(SB, T0, off)
            else:
                a.sw(SB, T0, off)
            a.ld(T3, T0, 0)
            a.emit64(T3)
            slot += 1
    P.append(halt_prog("store-load-matrix", "mem", store_load_matrix_build,
                       data=b"\x00" * 512))

    def byte_build_build(a):
        a.read_seed()
        a.li(T0, DATA_BASE)
        for i, b in enumerate([1, 2, 3, 4, 5, 6, 7, 8]):
            a.li(T1, b)
            a.sb(T1, T0, i)
        a.ld(T2, T0, 0)
        a.emit64(T2)  # 0x0807060504030201
        a.li(T1, 0xFF)
        a.sb(T1, T0, 3)
        a.ld(T2, T0, 0)
        a.emit64(T2)
        for i in range(8):
            a.lb(T2, T0, i)
            a.emit64(T2)
            a.lbu(T2, T0, i)
            a.emit64(T2)
        for i in (0, 2, 4, 6):
            a.lh(T2, T0, i)
            a.emit64(T2)
            a.lhu(T2, T0, i)
            a.emit64(T2)
        for i in (0, 4):
            a.lw(T2, T0, i)
            a.emit64(T2)
            a.lwu(T2, T0, i)
            a.emit64(T2)
        a.li(T1, 0xBEEF)
        a.sh(T1, T0, 2)
        a.ld(T2, T0, 0)
        a.emit64(T2)
        a.li(T1, 0xDEADBEEF)
        a.sw(T1, T0, 4)
        a.ld(T2, T0, 0)
        a.emit64(T2)
        a.mv(T1, SB)
        a.sd(T1, T0, 0)
        a.ld(T2, T0, 0)
        a.emit64(T2)
    P.append(halt_prog("byte-build-edge", "mem", byte_build_build,
                       data=b"\x00" * 64))

    def data_bss_build(a):
        a.read_seed()
        a.li(T0, DATA_BASE)
        a.ld(T1, T0, 0)
        a.emit64(T1)  # 0x1716151413121110
        a.ld(T1, T0, 24)
        a.emit64(T1)  # 0x2f2e2d2c2b2a2928
        a.ld(T1, T0, 32)
        a.emit64(T1)  # zero bytes from file
        a.li(T0, DATA_BASE + 0x100)  # inside BSS (memsz beyond filesz)
        a.ld(T1, T0, 0)
        a.emit64(T1)  # 0
        a.mv(T1, SB)
        a.sd(T1, T0, 0)
        a.ld(T2, T0, 0)
        a.emit64(T2)  # SB
        a.lw(T2, T0, 4)
        a.emit64(T2)  # high word of SB
    P.append(halt_prog("bss-zero-edge", "mem", data_bss_build,
                       data=bytes(range(0x10, 0x30)) + b"\x00" * 32, bss=0x400))

    def fence_build(a):
        a.read_seed()
        a.fence()
        a.add(T0, SB, SC)
        a.fence()
        a.emit64(T0)
        a.add(T1, T0, SD)
        a.fence()
        a.emit64(T1)
    P.append(halt_prog("fence-edge", "mem", fence_build))

    # ---------- control flow ----------
    def jal_jalr_build(a):
        a.read_seed()
        a.li(T0, 0x11)
        a.jal(X0, "j1")
        a.li(T0, 0x22)  # poison
        a.label("j1")
        a.emit64(T0)  # 0x11
        a.jal(RA, "j2")
        a.label("j2")
        a.emit64(RA)  # pc+4 of the jal
        # jalr bit-clearing: target|1 lands on target
        a.la(T0, "tgt")
        a.ori(T0, T0, 1)
        a.li(T2, 0x33)
        a.jalr(X0, T0, 0)
        a.li(T2, 0x44)  # poison
        a.label("tgt")
        a.emit64(T2)  # 0x33
        # jalr with negative imm and link
        a.la(T0, "tgt2")
        a.addi(T0, T0, 4)
        a.li(T1, 0x55)
        a.jalr(RA, T0, -4)
        a.li(T1, 0x66)  # poison
        a.label("tgt2")
        a.emit64(T1)  # 0x55
        a.emit64(RA)
        # backward branch loop x3
        a.li(T3, 0)
        a.li(T4, 3)
        a.label("loop")
        a.addi(T3, T3, 1)
        a.addi(T4, T4, -1)
        a.bne(T4, X0, "loop")
        a.emit64(T3)  # 3
        a.emit64(T4)  # 0
        # jalr absolute (rs1 holds full target)
        a.la(T0, "abs1")
        a.jalr(X0, T0, 0)
        a.nop()
        a.label("abs1")
        a.add(T5, SB, SC)
        a.emit64(T5)
    P.append(halt_prog("jal-jalr-edge", "ctrl", jal_jalr_build))

    def branch_build(a):
        a.li(T0, MIN)
        a.li(T1, MAX)
        a.li(T2, 0)
        a.li(T3, 1)
        a.blt(T0, T3, "b1")  # taken
        a.jal(X0, "bad")
        a.label("b1")
        a.blt(T3, T0, "bad")  # not taken
        a.addi(T4, X0, 1)
        a.bge(T0, T3, "bad")  # not taken
        a.addi(T4, T4, 1)
        a.bge(T3, T0, "b2")  # taken
        a.jal(X0, "bad")
        a.label("b2")
        a.emit64(T4)  # 2
        a.bltu(T0, T1, "b3")  # taken unsigned
        a.jal(X0, "bad")
        a.label("b3")
        a.bgeu(T0, T1, "bad")  # not taken
        a.addi(T4, X0, 5)
        a.bgeu(T1, T0, "b4")  # taken
        a.jal(X0, "bad")
        a.label("b4")
        a.emit64(T4)  # 5
        a.beq(X0, T2, "b5")  # taken
        a.jal(X0, "bad")
        a.label("b5")
        a.bne(X0, T2, "bad")  # not taken
        a.addi(T4, X0, 6)
        a.beq(T0, T0, "b6")
        a.jal(X0, "bad")
        a.label("b6")
        a.bne(T0, T0, "bad")  # not taken
        a.addi(T4, T4, 1)
        a.emit64(T4)  # 7
        a.blt(T0, T0, "bad")  # not taken (equal)
        a.bge(T0, T0, "b7")  # taken (equal)
        a.jal(X0, "bad")
        a.label("b7")
        a.emit64(T0)  # MIN
        a.slt(T5, SB, SC)
        a.emit64(T5)
        a.sltu(T5, SB, SC)
        a.emit64(T5)
        a.jal(X0, "done")
        a.label("bad")
        a.li(T6, 0xDEAD)
        a.emit64(T6)
        a.label("done")
        a.add(T5, SB, SC)
        a.emit64(T5)
    P.append(halt_prog("branch-edge", "ctrl", branch_build))

    def branch_range_build(a):
        """Backward branch near the full -4096 range, 3 iterations."""
        a.li(T0, 3)
        a.label("top")
        for _ in range(1020):
            a.nop()
        a.addi(T0, T0, -1)
        a.bne(T0, X0, "top")
        a.addi(T1, X0, 0x7A)
        a.emit64(T1)
    P.append(halt_prog("branch-range", "ctrl", branch_range_build))

    # ---------- workload arithmetic edges (seed-dependent) ----------
    def fib_build(a):
        a.read_seed()
        a.mv(T0, SA)
        a.andi(T0, T0, 31)
        a.addi(T0, T0, 16)
        a.mv(T1, SB)  # x
        a.mv(T2, SC)  # y
        a.label("fib_loop")
        a.mv(T3, T2)
        a.add(T2, T1, T2)
        a.mv(T1, T3)
        a.addi(T0, T0, -1)
        a.bne(T0, X0, "fib_loop")
        a.emit64(T1)
    P.append(halt_prog("workload-fib", "workload", fib_build))

    def hotcell_build(a):
        a.read_seed()
        a.li(T0, DATA_BASE)
        a.sw(SB, T0, 0)
        a.mv(T1, SA)
        a.andi(T1, T1, 31)
        a.addi(T1, T1, 16)
        a.label("hc_loop")
        a.lw(T2, T0, 0)
        a.addi(T2, T2, 1)
        a.sw(T2, T0, 0)
        a.addi(T1, T1, -1)
        a.bne(T1, X0, "hc_loop")
        a.lw(T3, T0, 0)
        a.emit64(T3)
    P.append(halt_prog("workload-hotcell", "workload", hotcell_build,
                       data=b"\x00" * 64))

    def pointer_chase_build(a):
        a.read_seed()
        a.li(T5, DATA_BASE)
        a.andi(T0, SA, 3)
        a.sw(T0, T5, 0)
        a.andi(T0, SB, 3)
        a.sw(T0, T5, 4)
        a.andi(T0, SC, 3)
        a.sw(T0, T5, 8)
        a.andi(T0, SD, 3)
        a.sw(T0, T5, 12)
        a.srli(T0, SD, 2)
        a.andi(T0, T0, 3)  # idx
        a.srli(T1, SD, 4)
        a.andi(T1, T1, 31)
        a.addi(T1, T1, 16)  # n
        a.label("pc_loop")
        a.slli(T2, T0, 2)
        a.add(T2, T5, T2)
        a.lw(T0, T2, 0)
        a.addi(T1, T1, -1)
        a.bne(T1, X0, "pc_loop")
        a.emit64(T0)
        # degenerate: all entries -> 1, start 0, 16 hops
        a.li(T0, 1)
        a.sw(T0, T5, 16)
        a.sw(T0, T5, 20)
        a.sw(T0, T5, 24)
        a.sw(T0, T5, 28)
        a.addi(T0, X0, 0)
        a.li(T1, 16)
        a.label("pc2")
        a.slli(T2, T0, 2)
        a.add(T2, T5, T2)
        a.lw(T0, T2, 16)
        a.addi(T1, T1, -1)
        a.bne(T1, X0, "pc2")
        a.emit64(T0)  # 1
        # self-loop: entry 2 -> 2
        a.li(T3, 2)
        a.sw(T3, T5, 32)
        a.sw(T3, T5, 36)
        a.sw(T3, T5, 40)
        a.sw(T3, T5, 44)
        a.addi(T0, X0, 2)
        a.li(T1, 31)
        a.label("pc3")
        a.slli(T2, T0, 2)
        a.add(T2, T5, T2)
        a.lw(T0, T2, 32)
        a.addi(T1, T1, -1)
        a.bne(T1, X0, "pc3")
        a.emit64(T0)  # 2
    P.append(halt_prog("workload-pointer-chase", "workload",
                       pointer_chase_build, data=b"\x00" * 128))

    def binsearch_build(a):
        a.read_seed()
        a.li(T5, DATA_BASE)
        a.sd(SA, T5, 0)
        a.sd(SB, T5, 8)
        a.sd(SC, T5, 16)
        for i in range(2):
            for j in range(2 - i):
                o1 = j * 8
                o2 = (j + 1) * 8
                a.ld(T0, T5, o1)
                a.ld(T1, T5, o2)
                a.bltu(T0, T1, "bs_skip%d_%d" % (i, j))
                a.sd(T0, T5, o2)
                a.sd(T1, T5, o1)
                a.label("bs_skip%d_%d" % (i, j))
        a.addi(T2, X0, 0)  # idx
        a.ld(T4, T5, 0)
        a.bgeu(T4, SD, "bs_q1")
        a.addi(T2, T2, 1)
        a.label("bs_q1")
        a.ld(T4, T5, 8)
        a.bgeu(T4, SD, "bs_q2")
        a.addi(T2, T2, 1)
        a.label("bs_q2")
        a.ld(T4, T5, 16)
        a.bgeu(T4, SD, "bs_q3")
        a.addi(T2, T2, 1)
        a.label("bs_q3")
        a.emit64(T2)
        # synthetic [1,2,3]: lower bounds 0->0, 1->0, 2->1, 3->2, 4->3
        a.addi(T0, T5, 0x100)
        a.li(T1, 1)
        a.sd(T1, T0, 0)
        a.li(T1, 2)
        a.sd(T1, T0, 8)
        a.li(T1, 3)
        a.sd(T1, T0, 16)
        for probe in (0, 1, 2, 3, 4):
            a.li(T2, probe)
            a.addi(T3, X0, 0)
            for k in range(3):
                a.ld(T4, T0, k * 8)
                a.bgeu(T4, T2, "bs_s%d_%d" % (probe, k))
                a.addi(T3, T3, 1)
                a.label("bs_s%d_%d" % (probe, k))
            a.emit64(T3)
        # duplicates [5,5,9]: 5->0, 6->2, 9->2, 10->3
        a.addi(T0, T5, 0x180)
        a.li(T1, 5)
        a.sd(T1, T0, 0)
        a.sd(T1, T0, 8)
        a.li(T1, 9)
        a.sd(T1, T0, 16)
        for probe in (5, 6, 9, 10):
            a.li(T2, probe)
            a.addi(T3, X0, 0)
            for k in range(3):
                a.ld(T4, T0, k * 8)
                a.bgeu(T4, T2, "bs_d%d_%d" % (probe, k))
                a.addi(T3, T3, 1)
                a.label("bs_d%d_%d" % (probe, k))
            a.emit64(T3)
    P.append(halt_prog("workload-binsearch", "workload", binsearch_build,
                       data=b"\x00" * 0x400))

    def bubble_at(a, base_off, tag):
        """In-memory unsigned bubble sort of 4 u64 at DATA_BASE+base_off."""
        for i in range(3):
            for j in range(3 - i):
                o1 = base_off + j * 8
                o2 = base_off + (j + 1) * 8
                a.ld(T0, T5, o1)
                a.ld(T1, T5, o2)
                a.bltu(T0, T1, "%s_%d_%d" % (tag, i, j))
                a.sd(T0, T5, o2)
                a.sd(T1, T5, o1)
                a.label("%s_%d_%d" % (tag, i, j))

    def radix_build(a):
        """LSB byte-radix sort of [a,b,c,d] via 256-entry count arrays."""
        a.read_seed()
        a.li(T5, DATA_BASE)
        a.sd(SA, T5, 0)
        a.sd(SB, T5, 8)
        a.sd(SC, T5, 16)
        a.sd(SD, T5, 24)
        # layout: src +0..0x20, dst +0x80..0xa0, counts +0x200..0x600
        a.addi(T0, X0, 0)  # pass
        a.label("rx_pass")
        # zero counts
        a.addi(T1, T5, 0x200)
        a.addi(T2, X0, 0)
        a.li(T3, 256)
        a.label("rx_zero")
        a.sw(X0, T1, 0)
        a.addi(T1, T1, 4)
        a.addi(T2, T2, 1)
        a.blt(T2, T3, "rx_zero")
        # count bytes: T2=i, T3=4, T4=value, T6=byte/scratch
        a.addi(T2, X0, 0)
        a.li(T3, 4)
        a.label("rx_count")
        a.slli(T4, T2, 3)
        a.add(T4, T5, T4)
        a.ld(T4, T4, 0)  # value
        a.slli(T6, T0, 3)
        a.srl(T6, T4, T6)
        a.andi(T6, T6, 0xFF)
        a.slli(T6, T6, 2)
        a.addi(T1, T5, 0x200)
        a.add(T1, T1, T6)  # &counts[byte]
        a.lw(T6, T1, 0)
        a.addi(T6, T6, 1)
        a.sw(T6, T1, 0)
        a.addi(T2, T2, 1)
        a.blt(T2, T3, "rx_count")
        # prefix sums
        a.addi(T1, T5, 0x200)
        a.addi(T2, T5, 0x204)
        a.li(T3, 255)
        a.label("rx_pfx")
        a.lw(T4, T1, 0)
        a.lw(T6, T2, 0)
        a.add(T6, T6, T4)
        a.sw(T6, T2, 0)
        a.addi(T1, T1, 4)
        a.addi(T2, T2, 4)
        a.addi(T3, T3, -1)
        a.bne(T3, X0, "rx_pfx")
        # scatter: T2=i, T3=4, T4=value, T1 scratch, T6 scratch
        a.addi(T2, X0, 0)
        a.li(T3, 4)
        a.label("rx_scatter")
        a.slli(T4, T2, 3)
        a.add(T4, T5, T4)
        a.ld(T4, T4, 0)  # value
        a.slli(T6, T0, 3)
        a.srl(T6, T4, T6)
        a.andi(T6, T6, 0xFF)
        a.slli(T6, T6, 2)
        a.addi(T1, T5, 0x200)
        a.add(T1, T1, T6)  # &counts[byte]
        a.lw(T6, T1, 0)  # dst idx
        a.addi(T1, T5, 0x80)
        a.slli(T6, T6, 3)
        a.add(T1, T1, T6)  # &dst[idx]
        a.sd(T4, T1, 0)
        # counts[byte]++ (recompute address)
        a.slli(T6, T0, 3)
        a.srl(T6, T4, T6)
        a.andi(T6, T6, 0xFF)
        a.slli(T6, T6, 2)
        a.addi(T1, T5, 0x200)
        a.add(T1, T1, T6)
        a.lw(T6, T1, 0)
        a.addi(T6, T6, 1)
        a.sw(T6, T1, 0)
        a.addi(T2, T2, 1)
        a.blt(T2, T3, "rx_scatter")
        # copy dst -> src
        a.addi(T2, X0, 0)
        a.li(T3, 4)
        a.label("rx_copy")
        a.slli(T4, T2, 3)
        a.add(T6, T5, T4)  # &src[i]
        a.addi(T4, T4, 0x80)
        a.add(T1, T5, T4)  # &dst[i]
        a.ld(T4, T1, 0)
        a.sd(T4, T6, 0)
        a.addi(T2, T2, 1)
        a.blt(T2, T3, "rx_copy")
        a.addi(T0, T0, 1)
        a.li(T3, 8)
        a.blt(T0, T3, "rx_pass")
        for i in range(4):
            a.ld(T2, T5, i * 8)
            a.emit64(T2)
        # synthetic: all-equal; reverse-ordered with sign bits (bubble sort)
        a.li(T1, 0xC0C0C0C0C0C0C0C0)
        a.sd(T1, T5, 0x300)
        a.sd(T1, T5, 0x308)
        a.sd(T1, T5, 0x310)
        a.sd(T1, T5, 0x318)
        bubble_at(a, 0x300, "rb1")
        for i in range(4):
            a.ld(T2, T5, 0x300 + i * 8)
            a.emit64(T2)
        a.li(T1, MIN)
        a.sd(T1, T5, 0x340)
        a.li(T1, 0x7FFFFFFFFFFFFFFF)
        a.sd(T1, T5, 0x348)
        a.li(T1, 0xFFFFFFFFFFFFFFFF)
        a.sd(T1, T5, 0x350)
        a.li(T1, 0)
        a.sd(T1, T5, 0x358)
        bubble_at(a, 0x340, "rb2")
        for i in range(4):
            a.ld(T2, T5, 0x340 + i * 8)
            a.emit64(T2)
    P.append(halt_prog("workload-radix", "workload", radix_build,
                       data=b"\x00" * 0x800, loose=True))

    def varint_build(a):
        a.read_seed()
        a.li(T5, DATA_BASE)
        mask = (1 << 56) - 1

        def leb_encode(value_reg, k, base):
            a.li(T1, mask)
            a.anding(T1, value_reg, T1)
            a.addi(T2, T5, base + k * 12)
            a.label("ve_more%d" % k)
            a.andi(T3, T1, 0x7F)
            a.srli(T1, T1, 7)
            a.bne(T1, X0, "ve_cont%d" % k)
            a.jal(X0, "ve_last%d" % k)
            a.label("ve_cont%d" % k)
            a.ori(T3, T3, 0x80)
            a.label("ve_last%d" % k)
            a.sb(T3, T2, 0)
            a.addi(T2, T2, 1)
            a.bne(T1, X0, "ve_more%d" % k)

        def leb_decode(k, base):
            a.addi(T2, T5, base + k * 12)
            a.addi(T4, X0, 0)
            a.addi(T3, X0, 0)
            a.label("vd_more%d" % k)
            a.lbu(T6, T2, 0)
            a.addi(T2, T2, 1)
            a.andi(T1, T6, 0x7F)
            a.sll(T1, T1, T3)
            a.oring(T4, T4, T1)
            a.addi(T3, T3, 7)
            a.andi(T1, T6, 0x80)
            a.bne(T1, X0, "vd_more%d" % k)
            a.emit64(T4)

        for k, reg in enumerate((SA, SB, SC, SD)):
            leb_encode(reg, k, 0x100)
            leb_decode(k, 0x100)
        for k, v in enumerate((0, 1, 1 << 55, mask)):
            a.li(T1, v)
            a.li(T2, 0)
            a.add(T2, T5, T2)  # T2 = base; encode writes via T2 offset k*12
            # encode value in T1 to buffer at 0x180+k*12
            a.li(T0, 0x180 + k * 12)
            a.add(T0, T5, T0)
            a.label("se_more%d" % k)
            a.andi(T3, T1, 0x7F)
            a.srli(T1, T1, 7)
            a.bne(T1, X0, "se_cont%d" % k)
            a.jal(X0, "se_last%d" % k)
            a.label("se_cont%d" % k)
            a.ori(T3, T3, 0x80)
            a.label("se_last%d" % k)
            a.sb(T3, T0, 0)
            a.addi(T0, T0, 1)
            a.bne(T1, X0, "se_more%d" % k)
            a.addi(T2, T5, 0x180 + k * 12)
            a.addi(T4, X0, 0)
            a.addi(T3, X0, 0)
            a.label("sd_more%d" % k)
            a.lbu(T6, T2, 0)
            a.addi(T2, T2, 1)
            a.andi(T1, T6, 0x7F)
            a.sll(T1, T1, T3)
            a.oring(T4, T4, T1)
            a.addi(T3, T3, 7)
            a.andi(T1, T6, 0x80)
            a.bne(T1, X0, "sd_more%d" % k)
            a.emit64(T4)
    P.append(halt_prog("workload-varint", "workload", varint_build,
                       data=b"\x00" * 0x400))

    def stream_copy_build(a):
        a.read_seed()
        a.li(T5, DATA_BASE)
        a.sd(SA, T5, 0)
        a.sd(SB, T5, 8)
        a.sd(SC, T5, 16)
        a.sd(SD, T5, 24)
        for i in range(4):
            a.ld(T0, T5, i * 8)
            a.addi(T1, T5, 0x100 + i * 8)
            a.sd(T0, T1, 0)
        for i in range(4):
            a.addi(T1, T5, 0x100 + i * 8)
            a.ld(T2, T1, 0)
            a.emit64(T2)
    P.append(halt_prog("workload-stream-copy", "workload",
                       stream_copy_build, data=b"\x00" * 0x200))

    # ---------- ECALL corners ----------
    def ecall_read_build(a):
        for off in (0, 7, 8, 16, 24, 25, 31, 32, 33, 63, 64, 0x100,
                    0x7FFFFFFF, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF,
                    MAX - 7, MAX):
            a.li(A0, off)
            a.addi(A7, X0, 2)
            a.ecall()
            a.emit64(A0)
        a.addi(A7, X0, 1)
        a.ecall()
        a.emit64(A0)  # 32
        a.addi(A7, X0, 2)  # offset still 32 -> 0
        a.ecall()
        a.emit64(A0)
        a.addi(A7, X0, 1)
        a.ecall()
        a.emit64(A0)  # 32
        a.li(T0, 0x1234)
        a.addi(A0, X0, 8)
        a.addi(A7, X0, 2)
        a.ecall()
        a.emit64(T0)  # unchanged by ECALL
        a.emit64(A0)  # word b
        # other regs untouched
        a.li(T1, 0x5A5A)
        a.addi(A0, X0, 0)
        a.addi(A7, X0, 2)
        a.ecall()
        a.emit64(T1)
    P.append(halt_prog("ecall-read-edge", "ecall", ecall_read_build))

    def ecall_write_build(a):
        a.read_seed()
        for n in range(1, 9):
            if n % 2:
                a.li(A0, 0x0102030405060708)
            else:
                a.mv(A0, SB)
            a.li(A1, n)
            a.addi(A7, X0, 3)
            a.ecall()
        for off in (0, 8, 16, 24):
            a.addi(A0, X0, off)
            a.addi(A7, X0, 2)
            a.ecall()
            a.li(A1, 1)
            a.addi(A7, X0, 3)
            a.ecall()
        for n in (2, 3, 5, 7):
            a.addi(A0, X0, 0)
            a.li(A1, n)
            a.addi(A7, X0, 3)
            a.ecall()
            a.li(A0, 0xFFFFFFFFFFFFFFFF)
            a.li(A1, n)
            a.addi(A7, X0, 3)
            a.ecall()
    P.append(halt_prog("ecall-write-edge", "ecall", ecall_write_build))

    def ecall_out4k_build(a):
        """512 * 8 B = 4096 B output via a xorshift stream."""
        a.read_seed()
        a.mv(T0, SB)
        a.li(T1, 512)
        a.label("o4_loop")
        a.slli(T2, T0, 13)
        a.xoring(T0, T0, T2)
        a.srli(T2, T0, 7)
        a.xoring(T0, T0, T2)
        a.slli(T2, T0, 17)
        a.xoring(T0, T0, T2)
        a.mv(A0, T0)
        a.li(A1, 8)
        a.addi(A7, X0, 3)
        a.ecall()
        a.addi(T1, T1, -1)
        a.bne(T1, X0, "o4_loop")
    P.append(halt_prog("ecall-output-4k", "ecall", ecall_out4k_build,
                       loose=True))

    # ---------- seeded random fuzz ----------
    for fi in range(14):
        def fuzz_build(a, seedno=fi):
            r = random.Random((0xC0FFEE2026 << 8) | seedno)
            regs = list(range(5, 31))
            for rd in regs[:10]:
                a.li(rd, r.getrandbits(64))

            def op_add(rd, x, y):
                a.add(rd, x, y)

            def op_sub(rd, x, y):
                a.sub(rd, x, y)

            def op_sll(rd, x, y):
                a.sll(rd, x, y)

            def op_slt(rd, x, y):
                a.slt(rd, x, y)

            def op_sltu(rd, x, y):
                a.sltu(rd, x, y)

            def op_xor(rd, x, y):
                a.xoring(rd, x, y)

            def op_srl(rd, x, y):
                a.srl(rd, x, y)

            def op_sra(rd, x, y):
                a.sra(rd, x, y)

            def op_or(rd, x, y):
                a.oring(rd, x, y)

            def op_and(rd, x, y):
                a.anding(rd, x, y)

            def op_addw(rd, x, y):
                a.addw(rd, x, y)

            def op_subw(rd, x, y):
                a.subw(rd, x, y)

            def op_sllw(rd, x, y):
                a.sllw(rd, x, y)

            def op_srlw(rd, x, y):
                a.srlw(rd, x, y)

            def op_sraw(rd, x, y):
                a.sraw(rd, x, y)

            def op_addi(rd, x):
                a.addi(rd, x, r.randint(-2048, 2047))

            def op_slti(rd, x):
                a.slti(rd, x, r.randint(-2048, 2047))

            def op_sltiu(rd, x):
                a.sltiu(rd, x, r.randint(-2048, 2047))

            def op_xori(rd, x):
                a.xori(rd, x, r.randint(-2048, 2047))

            def op_ori(rd, x):
                a.ori(rd, x, r.randint(-2048, 2047))

            def op_andi(rd, x):
                a.andi(rd, x, r.randint(-2048, 2047))

            def op_addiw(rd, x):
                a.addiw(rd, x, r.randint(-2048, 2047))

            def op_slli(rd, x):
                a.slli(rd, x, r.randint(0, 63))

            def op_srli(rd, x):
                a.srli(rd, x, r.randint(0, 63))

            def op_srai(rd, x):
                a.srai(rd, x, r.randint(0, 63))

            def op_slliw(rd, x):
                a.slliw(rd, x, r.randint(0, 31))

            def op_srliw(rd, x):
                a.srliw(rd, x, r.randint(0, 31))

            def op_sraiw(rd, x):
                a.sraiw(rd, x, r.randint(0, 31))

            def op_lui(rd):
                a.lui(rd, r.getrandbits(20))

            def op_auipc(rd):
                a.auipc(rd, r.getrandbits(20))

            bin_ops = [op_add, op_sub, op_sll, op_slt, op_sltu, op_xor,
                       op_srl, op_sra, op_or, op_and, op_addw, op_subw,
                       op_sllw, op_srlw, op_sraw]
            un_ops = [op_addi, op_slti, op_sltiu, op_xori, op_ori, op_andi,
                      op_addiw, op_slli, op_srli, op_srai, op_slliw,
                      op_srliw, op_sraiw]
            nil_ops = [op_lui, op_auipc]
            for _ in range(70):
                cls = r.random()
                rd = r.choice(regs)
                if rd == T6:
                    rd = T5
                if cls < 0.55:
                    r.choice(bin_ops)(rd, r.choice(regs), r.choice(regs))
                elif cls < 0.92:
                    r.choice(un_ops)(rd, r.choice(regs))
                else:
                    r.choice(nil_ops)(rd)
            a.li(T0, 0)
            for rd in regs:
                a.slli(T1, T0, 7)
                a.srli(T2, T0, 57)
                a.oring(T1, T1, T2)
                a.xoring(T0, T1, rd)
            a.emit64(T0)
            for rd in (5, 6, 7, 25, 26):
                a.emit64(rd)
        P.append(halt_prog("fuzz-alu-%02d" % fi, "fuzz", fuzz_build))

    for mi in range(4):
        def memfuzz_build(a, seedno=mi):
            r = random.Random((0xABCD2026 << 8) | seedno)
            a.read_seed()
            a.li(T5, DATA_BASE)
            a.li(T0, 0)
            a.sd(T0, T5, 0)
            a.sd(T0, T5, 8)
            a.sd(T0, T5, 16)
            a.sd(T0, T5, 24)
            srcs = [SB, SC, SD, T0]
            for _ in range(60):
                w = r.choice((1, 2, 4, 8))
                off = r.randrange(0, 33 - w, w)  # naturally aligned in window
                if r.random() < 0.5:
                    src = r.choice(srcs)
                    if w == 1:
                        a.sb(src, T5, off)
                    elif w == 2:
                        a.sh(src, T5, off)
                    elif w == 4:
                        a.sw(src, T5, off)
                    else:
                        a.sd(src, T5, off)
                else:
                    dst = r.choice((T0, T1))
                    if w == 1:
                        if r.random() < 0.5:
                            a.lb(dst, T5, off)
                        else:
                            a.lbu(dst, T5, off)
                    elif w == 2:
                        if r.random() < 0.5:
                            a.lh(dst, T5, off)
                        else:
                            a.lhu(dst, T5, off)
                    elif w == 4:
                        if r.random() < 0.5:
                            a.lw(dst, T5, off)
                        else:
                            a.lwu(dst, T5, off)
                    else:
                        a.ld(dst, T5, off)
            for i in range(4):
                a.ld(T2, T5, i * 8)
                a.emit64(T2)
        P.append(halt_prog("fuzz-mem-%02d" % mi, "fuzz", memfuzz_build,
                           data=b"\x00" * 64))

    # ---------- expected-fault programs (cross-check only) ----------
    def f_store_imem(a):
        a.li(T0, CODE_BASE)
        a.li(T1, 0x1111)
        a.sw(T1, T0, 0)
        a.emit64(T1)
    P.append(fault_prog("fault-store-imem", "fault", f_store_imem,
                        "store-to-imem"))

    def f_misaligned_lw(a):
        a.li(T0, DATA_BASE)
        a.li(T1, 1)
        a.sw(T1, T0, 0)
        a.addi(T0, T0, 1)
        a.lw(T2, T0, 0)
        a.emit64(T2)
    P.append(fault_prog("fault-misaligned-lw", "fault", f_misaligned_lw,
                        "misaligned", data=b"\x00" * 64))

    def f_misaligned_sh(a):
        a.li(T0, DATA_BASE)
        a.addi(T0, T0, 1)
        a.li(T1, 0xBEEF)
        a.sh(T1, T0, 0)
        a.emit64(T1)
    P.append(fault_prog("fault-misaligned-sh", "fault", f_misaligned_sh,
                        "misaligned", data=b"\x00" * 64))

    def f_ecall3_len0(a):
        a.li(A0, 0x41)
        a.addi(A1, X0, 0)
        a.addi(A7, X0, 3)
        a.ecall()
    P.append(fault_prog("fault-ecall3-len0", "fault", f_ecall3_len0,
                        "ecall3-length"))

    def f_ecall3_len9(a):
        a.li(A0, 0x41)
        a.addi(A1, X0, 9)
        a.addi(A7, X0, 3)
        a.ecall()
    P.append(fault_prog("fault-ecall3-len9", "fault", f_ecall3_len9,
                        "ecall3-length"))

    def f_halt_invalid(a):
        a.addi(A0, X0, 1)
        a.addi(A7, X0, 93)
        a.ecall()
    P.append(fault_prog("fault-halt-invalid", "fault", f_halt_invalid,
                        "halt-invalid"))

    def f_ecall_unknown(a):
        a.li(A0, 0)
        a.addi(A7, X0, 42)
        a.ecall()
    P.append(fault_prog("fault-ecall-unknown", "fault", f_ecall_unknown,
                        "ecall-unknown"))

    def f_ebreak(a):
        a.li(T0, 1)
        a.ebreak()
        a.emit64(T0)
    P.append(fault_prog("fault-ebreak", "fault", f_ebreak, "ebreak"))

    def f_fetch_misaligned(a):
        a.la(T0, "aligned_target")
        a.ori(T0, T0, 2)  # bit 1: JALR clears only bit 0
        a.li(T2, 0x55)
        a.jalr(X0, T0, 0)
        a.label("aligned_target")
        a.emit64(T2)
    P.append(fault_prog("fault-fetch-misaligned", "fault", f_fetch_misaligned,
                        "misaligned"))

    def f_illegal_mul(a):
        a.li(T0, 6)
        a.li(T1, 7)
        a.enc_r(0x01, T1, T0, 0, T2, 0x33)  # MUL (M extension): illegal
        a.emit64(T2)
    P.append(fault_prog("fault-illegal-mul", "fault", f_illegal_mul, "illegal"))

    def f_privileged(a):
        a.li(T0, 5)
        a.raw(0x30051073)  # csrrw zero, cycle, t0: privileged
        a.emit64(T0)
    P.append(fault_prog("fault-privileged-csr", "fault", f_privileged,
                        "privileged"))

    def f_fetch_outside(a):
        a.li(T0, 0x0)
        a.jalr(X0, T0, 0)
    P.append(fault_prog("fault-fetch-outside-imem", "fault", f_fetch_outside,
                        "outside-imem"))

    return P


def next_pow2(n):
    p = 1
    while p < n:
        p <<= 1
    return p


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "corpus"
    os.makedirs(outdir, exist_ok=True)
    programs = build_programs()
    manifest = []
    for i, p in enumerate(programs):
        blob = make_elf(p.asm, p.data, p.bss)
        seed = hashlib.sha256(
            ("magnetar-hunt|%s|%d" % (p.name, i)).encode()).digest()
        fname = p.name + ".elf"
        fpath = os.path.join(outdir, fname)
        with open(fpath, "wb") as f:
            f.write(blob)
        status, cycles, out = refint.run_file(fpath, seed, 20_000_000)
        entry = {
            "name": p.name, "file": fname, "category": p.category,
            "valid": p.valid, "expect": p.expect, "loose": p.loose,
            "seed": seed.hex(), "status": status, "cycles": cycles,
            "output_hex": out.hex(),
            "elf_sha256": hashlib.sha256(blob).hexdigest(),
            "output_len": len(out),
        }
        if not p.valid:
            if not status.startswith("fault:") or p.expect not in status:
                raise SystemExit("GENERATOR BUG: %s expected fault '%s' got %r"
                                 % (p.name, p.expect, status))
        else:
            if status != "halt":
                raise SystemExit("GENERATOR BUG: %s expected halt got %r"
                                 % (p.name, status))
            need = next_pow2(cycles + 64)
            entry["prove_cycles"] = min(max(4096, need), 65536) \
                if need <= 65536 else None
        manifest.append(entry)
        print("%-28s %-9s %-9s cycles=%-6d out=%dB" %
              (p.name, p.category, status.split(":")[0], cycles, len(out)))
    with open(os.path.join(outdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1)
    valid = sum(1 for e in manifest if e["valid"])
    provable = sum(1 for e in manifest if e.get("prove_cycles"))
    print("---\n%d programs (%d valid-halt, %d expected-fault, %d provable)"
          % (len(manifest), valid, len(manifest) - valid, provable))


if __name__ == "__main__":
    main()
