#!/usr/bin/env python3
"""fresh_battery.py — FRESH-ELF hardening battery for Magnetar.

Generates fresh RV64I guest ELFs (pure-Python ELF emission, no rustc) that
stress the loader / decoder / virtual-expansion / prove path beyond what the
15 manifest workloads cover, plus an INDEPENDENT RV64I reference interpreter
(written from the commission's execution-ABI paragraph, sharing no code with
mvm/mprove) that computes each guest's expected public output and retired
count by EXECUTION, so every battery guest's proof output can be checked
against semantics the Rust stack never touched.

Subcommands:
  gen <outdir>            write <outdir>/<name>.elf for every battery guest
  expect <elf> <seedhex>  run the independent model: print "<outhex> <retired>"
  list                    table of guests and the shape each covers

The Rust-source guests (fresh-rc-*) are built by fresh_battery.sh (rustc +
normalize, the guests/build.sh recipe); their expected outputs come from
fresh_models.py. Everything in THIS file is generated fresh — arbitrary valid
ELF layouts of the kind the hidden check's generator can produce.
"""

import os
import struct
import sys

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

# ---------------------------------------------------------------------------
# ELF64 emission (ET_EXEC, e_machine=243, e_flags=0, 56-byte phdrs)
# ---------------------------------------------------------------------------

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4


def build_elf(entry, segs):
    """segs: list of (vaddr, flags, file_bytes, memsz); memsz >= len(file)."""
    n = len(segs)
    ehdr_sz, phdr_sz = 64, 56
    off = ehdr_sz + n * phdr_sz
    placed = []
    phdrs = []
    for vaddr, flags, data, memsz in segs:
        memsz = max(memsz, len(data))
        phdrs.append((PT_LOAD, flags, off, vaddr, len(data), memsz, 4))
        placed.append((off, data))
        off += len(data)
        off = (off + 3) & ~3
    e = bytearray(ehdr_sz)
    e[0:4] = b"\x7fELF"
    e[4] = 2  # ELFCLASS64
    e[5] = 1  # LE
    e[6] = 1  # EI_VERSION
    struct.pack_into("<HH", e, 16, 2, 243)  # ET_EXEC, RISCV
    struct.pack_into("<I", e, 20, 1)
    struct.pack_into("<Q", e, 24, entry)
    struct.pack_into("<Q", e, 32, ehdr_sz)
    struct.pack_into("<I", e, 48, 0)
    struct.pack_into("<HHH", e, 54, phdr_sz, n, 40)
    for (_pt, _fl, o, va, fsz, msz, al) in phdrs:
        p = bytearray(phdr_sz)
        struct.pack_into("<II", p, 0, PT_LOAD, _fl)
        struct.pack_into("<QQQ", p, 8, o, va, va)
        struct.pack_into("<QQ", p, 32, fsz, msz)
        struct.pack_into("<Q", p, 48, al)
        e.extend(p)
    blob = bytearray(e)
    for o, data in placed:
        if len(blob) < o:
            blob.extend(b"\x00" * (o - len(blob)))
        blob[o : o + len(data)] = data
    return bytes(blob)


# ---------------------------------------------------------------------------
# Instruction encoders (plain RV64I)
# ---------------------------------------------------------------------------

X0, RA, SP = 0, 1, 2
T0, T1, T2, T3, T4, T5, T6 = 5, 6, 7, 28, 29, 30, 31
S0, S1 = 8, 9
A0, A1, A2, A3, A4, A5, A6, A7 = 10, 11, 12, 13, 14, 15, 16, 17
SCR = T6  # macro scratch (never live across macros)


def r_type(op, f3, f7, rd, rs1, rs2):
    return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op


def i_type(op, f3, imm, rd, rs1):
    return ((imm & 0xFFF) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op


def s_type(f3, imm, rs1, rs2):
    v = imm & 0xFFF
    return ((v >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((v & 0x1F) << 7) | 0x23


def b_type(f3, off, rs1, rs2):
    o = off & 0x1FFF
    return (
        (((o >> 12) & 1) << 31)
        | (((o >> 5) & 0x3F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | (((o >> 1) & 0xF) << 8)
        | (((o >> 11) & 1) << 7)
        | 0x63
    )


def u_type(op, imm20, rd):
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | op


def j_type(off, rd):
    o = off & 0x1FFFFF
    return (
        (((o >> 20) & 1) << 31)
        | (((o >> 1) & 0x3FF) << 21)
        | (((o >> 11) & 1) << 20)
        | (((o >> 12) & 0x3FF) << 12)
        | (rd << 7)
        | 0x6F
    )


def ADDI(rd, rs1, imm):
    return i_type(0x13, 0, imm, rd, rs1)


def SLTI(rd, rs1, imm):
    return i_type(0x13, 2, imm, rd, rs1)


def SLTIU(rd, rs1, imm):
    return i_type(0x13, 3, imm, rd, rs1)


def XORI(rd, rs1, imm):
    return i_type(0x13, 4, imm, rd, rs1)


def ORI(rd, rs1, imm):
    return i_type(0x13, 6, imm, rd, rs1)


def ANDI(rd, rs1, imm):
    return i_type(0x13, 7, imm, rd, rs1)


def SLLI(rd, rs1, sh):
    assert 0 <= sh <= 63
    return i_type(0x13, 1, sh, rd, rs1)


def SRLI(rd, rs1, sh):
    assert 0 <= sh <= 63
    return i_type(0x13, 5, sh, rd, rs1)


def SRAI(rd, rs1, sh):
    assert 0 <= sh <= 63
    return i_type(0x13, 5, sh | 0x400, rd, rs1)


def ADDIW(rd, rs1, imm):
    return i_type(0x1B, 0, imm, rd, rs1)


def SLLIW(rd, rs1, sh):
    assert 0 <= sh <= 31
    return i_type(0x1B, 1, sh, rd, rs1)


def SRLIW(rd, rs1, sh):
    assert 0 <= sh <= 31
    return i_type(0x1B, 5, sh, rd, rs1)


def SRAIW(rd, rs1, sh):
    assert 0 <= sh <= 31
    return i_type(0x1B, 5, sh | 0x400, rd, rs1)


def ADD(rd, rs1, rs2):
    return r_type(0x33, 0, 0x00, rd, rs1, rs2)


def SUB(rd, rs1, rs2):
    return r_type(0x33, 0, 0x20, rd, rs1, rs2)


def SLL(rd, rs1, rs2):
    return r_type(0x33, 1, 0x00, rd, rs1, rs2)


def SLT(rd, rs1, rs2):
    return r_type(0x33, 2, 0x00, rd, rs1, rs2)


def SLTU(rd, rs1, rs2):
    return r_type(0x33, 3, 0x00, rd, rs1, rs2)


def XOR(rd, rs1, rs2):
    return r_type(0x33, 4, 0x00, rd, rs1, rs2)


def SRL(rd, rs1, rs2):
    return r_type(0x33, 5, 0x00, rd, rs1, rs2)


def SRA(rd, rs1, rs2):
    return r_type(0x33, 5, 0x20, rd, rs1, rs2)


def OR(rd, rs1, rs2):
    return r_type(0x33, 6, 0x00, rd, rs1, rs2)


def AND(rd, rs1, rs2):
    return r_type(0x33, 7, 0x00, rd, rs1, rs2)


def ADDW(rd, rs1, rs2):
    return r_type(0x3B, 0, 0x00, rd, rs1, rs2)


def SUBW(rd, rs1, rs2):
    return r_type(0x3B, 0, 0x20, rd, rs1, rs2)


def SLLW(rd, rs1, rs2):
    return r_type(0x3B, 1, 0x00, rd, rs1, rs2)


def SRLW(rd, rs1, rs2):
    return r_type(0x3B, 5, 0x00, rd, rs1, rs2)


def SRAW(rd, rs1, rs2):
    return r_type(0x3B, 5, 0x20, rd, rs1, rs2)


def LUI(rd, imm20):
    return u_type(0x37, imm20, rd)


def AUIPC(rd, imm20):
    return u_type(0x17, imm20, rd)


def JALR(rd, rs1, imm=0):
    return i_type(0x67, 0, imm, rd, rs1)


LB, LH, LW, LBU, LHU, LWU, LD = 0, 1, 2, 4, 5, 6, 3


def LOAD(kind, rd, rs1, imm):
    return i_type(0x03, kind, imm, rd, rs1)


def SB(rs1, rs2, imm):
    return s_type(0, imm, rs1, rs2)


def SH(rs1, rs2, imm):
    return s_type(1, imm, rs1, rs2)


def SW(rs1, rs2, imm):
    return s_type(2, imm, rs1, rs2)


def SD(rs1, rs2, imm):
    return s_type(3, imm, rs1, rs2)


FENCE = 0x0FF0000F
ECALL = 0x00000073
EBREAK = 0x00100073
NOP = ADDI(X0, X0, 0)


# ---------------------------------------------------------------------------
# Multi-segment assembler with a SHARED label table (labels are absolute
# vaddrs; branch/JAL offsets and `la` (LUI+ADDI, fixed 2 words) resolve in a
# second pass, so forward references across segments work).
# ---------------------------------------------------------------------------


class Asm:
    def __init__(self, base, labels=None):
        self.base = base
        self.labels = labels if labels is not None else {}
        self.items = []

    def emit(self, *ws):
        for w in ws:
            assert isinstance(w, int), f"emit expects ints, got {w!r}"
            self.items.append(w)

    def label(self, name):
        assert name not in self.labels
        self.items.append(("L", name))

    def branch(self, f3, rs1, rs2, lbl):
        self.items.append(("B", f3, rs1, rs2, lbl))

    def jal(self, rd, lbl):
        self.items.append(("J", rd, lbl))

    def la(self, rd, lbl):
        """rd = absolute address of label (exactly 2 words)."""
        self.items.append(("LA", rd, lbl))

    def scan(self):
        """Pass 1 only: register every label's absolute address (shared
        table), so multi-segment guests can cross-reference."""
        pos = 0
        for it in self.items:
            if isinstance(it, tuple) and it[0] == "L":
                self.labels[it[1]] = self.base + 4 * pos
            elif isinstance(it, tuple) and it[0] == "LA":
                pos += 2
            else:
                pos += 1

    def resolve(self):
        # pass 1: label absolute addresses
        self.scan()
        # pass 2: encode
        out = []
        pos = 0
        for it in self.items:
            here = self.base + 4 * pos
            if isinstance(it, int):
                out.append(it)
                pos += 1
            elif it[0] == "B":
                _, f3, rs1, rs2, lbl = it
                out.append(b_type(f3, self.labels[lbl] - here, rs1, rs2))
                pos += 1
            elif it[0] == "J":
                _, rd, lbl = it
                out.append(j_type(self.labels[lbl] - here, rd))
                pos += 1
            elif it[0] == "LA":
                _, rd, lbl = it
                hi, lo = split_lui(self.labels[lbl])
                out.append(LUI(rd, hi))
                out.append(ADDI(rd, rd, lo))
                pos += 2
        return out

    def blob(self):
        return b"".join(struct.pack("<I", w) for w in self.resolve())


def split_lui(v):
    """(hi20, lo12) so LUI+ADDI yields the SIGN-EXTENDED 32-bit value."""
    lo = v & 0xFFF
    if lo >= 0x800:
        lo -= 0x1000
    base = (v - lo) & MASK32
    return base >> 12, lo


def words_blob(words):
    return b"".join(struct.pack("<I", w) for w in words)


# ---------------------------------------------------------------------------
# Guest-building macros
# ---------------------------------------------------------------------------


def load_const(a, dst, value):
    """dst = any u64 constant (LUI/ADDI [+SLLI/SRLI] [+LUI/ADDI/SLLI/OR])."""
    v = value & MASK64
    lo32, hi32 = v & MASK32, v >> 32
    hi, lo = split_lui(lo32)
    a.emit(LUI(dst, hi), ADDI(dst, dst, lo))
    if lo32 >= 0x80000000:
        a.emit(SLLI(dst, dst, 32), SRLI(dst, dst, 32))
    if hi32:
        uhi, ulo = split_lui(hi32)
        a.emit(LUI(SCR, uhi), ADDI(SCR, SCR, ulo))
        a.emit(SLLI(SCR, SCR, 32), OR(dst, dst, SCR))


def read_word(a, off, dst):
    """dst = input LE u64 at byte offset off (off: u32/u64 constant)."""
    if off > 0xFFFFF:
        load_const(a, A0, off)
    elif off <= 2047:
        a.emit(ADDI(A0, X0, off))
    else:
        hi, lo = split_lui(off)
        a.emit(LUI(A0, hi), ADDI(A0, A0, lo))
    a.emit(ADDI(A7, X0, 2), ECALL, ADDI(dst, A0, 0))


def emit64(a, src):
    a.emit(ADDI(A0, src, 0), ADDI(A1, X0, 8), ADDI(A7, X0, 3), ECALL)


def emit_n(a, src, n):
    a.emit(ADDI(A0, src, 0), ADDI(A1, X0, n), ADDI(A7, X0, 3), ECALL)


def exit0(a):
    a.emit(ADDI(A7, X0, 93), ADDI(A0, X0, 0), ECALL)


def seed_words(a, n=4, dsts=(S0, S1, A4, A5)):
    for i in range(n):
        read_word(a, 8 * i, dsts[i])


# ---------------------------------------------------------------------------
# Independent RV64I reference interpreter (commission ABI text only)
# ---------------------------------------------------------------------------


class ModelFault(Exception):
    pass


def _sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


class VM:
    def __init__(self, elf, inp):
        assert len(inp) == 32
        if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
            raise ModelFault("bad ident")
        e_type, e_machine = struct.unpack_from("<HH", elf, 16)
        (entry,) = struct.unpack_from("<Q", elf, 24)
        (phoff,) = struct.unpack_from("<Q", elf, 32)
        (flags,) = struct.unpack_from("<I", elf, 48)
        phentsize, phnum = struct.unpack_from("<HH", elf, 54)
        assert e_type == 2 and e_machine == 243 and flags == 0 and phentsize == 56
        self.xsegs, self.dsegs = [], []
        for i in range(phnum):
            p_type, p_flags = struct.unpack_from("<II", elf, phoff + i * 56)
            p_offset, p_vaddr = struct.unpack_from("<QQ", elf, phoff + i * 56 + 8)
            p_filesz, p_memsz = struct.unpack_from("<QQ", elf, phoff + i * 56 + 32)
            if p_type != PT_LOAD:
                continue
            data = elf[p_offset : p_offset + p_filesz]
            data = data + b"\x00" * (p_memsz - p_filesz)
            (self.xsegs if p_flags & PF_X else self.dsegs).append((p_vaddr, data))
        self.dmem = {}
        for va, data in self.dsegs:
            for i, b in enumerate(data):
                self.dmem[va + i] = b
        self.inp = inp
        self.x = [0] * 32
        self.x[SP] = 0xFFFFF000
        self.pc = entry
        self.out = bytearray()
        self.retired = 0
        self.halted = False

    def rbyte(self, a):
        return self.dmem.get(a & MASK32, 0)

    def wbyte(self, a, b):
        a &= MASK32
        for va, data in self.xsegs:
            if va <= a < va + len(data):
                raise ModelFault("store to imem")
        self.dmem[a] = b

    def rbits(self, a, n):
        v = 0
        for i in range(n):
            v |= self.rbyte(a + i) << (8 * i)
        return v

    def dload(self, a, n):
        if a % n:
            raise ModelFault("misaligned load")
        return self.rbits(a, n)

    def dstore(self, a, n, v):
        if a % n:
            raise ModelFault("misaligned store")
        for i in range(n):
            self.wbyte(a + i, (v >> (8 * i)) & 0xFF)

    def fetch(self):
        if self.pc & 3:
            raise ModelFault("misaligned fetch")
        for va, data in self.xsegs:
            if va <= self.pc < va + len(data):
                if self.pc + 4 > va + len(data):
                    raise ModelFault("fetch straddles xseg")
                return struct.unpack_from("<I", data, self.pc - va)[0]
        raise ModelFault("fetch outside imem")

    def ecall(self):
        n = self.x[A7]
        if n == 1:
            self.x[A0] = 32
        elif n == 2:
            off = self.x[A0]
            self.x[A0] = int.from_bytes(self.inp[off : off + 8], "little") if off < 32 else 0
        elif n == 3:
            k = self.x[A1]
            if not 1 <= k <= 8:
                raise ModelFault("ecall3 length")
            if len(self.out) + k > (1 << 20):
                raise ModelFault("ecall3 tape")
            self.out.extend((self.x[A0] & ((1 << (8 * k)) - 1)).to_bytes(k, "little"))
        elif n == 93:
            if self.x[A0] == 0:
                self.halted = True
            else:
                raise ModelFault("ecall93 nonzero")
        else:
            raise ModelFault("unknown ecall")

    def step(self):
        w = self.fetch()
        x = self.x
        op = w & 0x7F
        rd = (w >> 7) & 0x1F
        f3 = (w >> 12) & 0x7
        rs1 = (w >> 15) & 0x1F
        rs2 = (w >> 20) & 0x1F
        f7 = (w >> 25) & 0x7F
        sh = (w >> 20) & 0x3F
        imm_i = _sext(w >> 20, 12)
        imm_s = _sext(((w >> 25) << 5) | ((w >> 7) & 0x1F), 12)
        imm_b = _sext(
            (((w >> 31) & 1) << 12)
            | (((w >> 7) & 1) << 11)
            | (((w >> 25) & 0x3F) << 5)
            | (((w >> 8) & 0xF) << 1),
            13,
        )
        imm_u = _sext(w & 0xFFFFF000, 32)
        imm_j = _sext(
            (((w >> 31) & 1) << 20)
            | (((w >> 12) & 0xFF) << 12)
            | (((w >> 20) & 1) << 11)
            | (((w >> 21) & 0x3FF) << 1),
            21,
        )
        npc = (self.pc + 4) & MASK64
        val = None

        if op == 0x37:  # LUI
            val = imm_u & MASK64
        elif op == 0x17:  # AUIPC
            val = (self.pc + imm_u) & MASK64
        elif op == 0x6F:  # JAL
            val = (self.pc + 4) & MASK64
            npc = (self.pc + imm_j) & MASK64
        elif op == 0x67 and f3 == 0:  # JALR
            val = (self.pc + 4) & MASK64
            npc = (x[rs1] + imm_i) & ~1 & MASK64
        elif op == 0x63:  # branches
            aa, b = x[rs1], x[rs2]
            take = (
                aa == b
                if f3 == 0
                else aa != b
                if f3 == 1
                else _sext(aa, 64) < _sext(b, 64)
                if f3 == 4
                else _sext(aa, 64) >= _sext(b, 64)
                if f3 == 5
                else aa < b
                if f3 == 6
                else aa >= b
                if f3 == 7
                else None
            )
            if take is None:
                raise ModelFault("bad branch f3")
            if take:
                npc = (self.pc + imm_b) & MASK64
        elif op == 0x03:  # loads
            a = (x[rs1] + imm_i) & MASK32
            if f3 == 0:
                val = _sext(self.rbits(a, 1), 8) & MASK64
            elif f3 == 1:
                if a % 2:
                    raise ModelFault("misaligned lh")
                val = _sext(self.rbits(a, 2), 16) & MASK64
            elif f3 == 2:
                if a % 4:
                    raise ModelFault("misaligned lw")
                val = _sext(self.rbits(a, 4), 32) & MASK64
            elif f3 == 3:
                val = self.dload(a, 8)
            elif f3 == 4:
                val = self.rbits(a, 1)
            elif f3 == 5:
                if a % 2:
                    raise ModelFault("misaligned lhu")
                val = self.rbits(a, 2)
            elif f3 == 6:
                if a % 4:
                    raise ModelFault("misaligned lwu")
                val = self.rbits(a, 4)
            else:
                raise ModelFault("bad load f3")
        elif op == 0x23:  # stores
            a = (x[rs1] + imm_s) & MASK32
            if f3 == 0:
                self.dstore(a, 1, x[rs2])
            elif f3 == 1:
                self.dstore(a, 2, x[rs2])
            elif f3 == 2:
                self.dstore(a, 4, x[rs2])
            elif f3 == 3:
                self.dstore(a, 8, x[rs2])
            else:
                raise ModelFault("bad store f3")
        elif op == 0x13:  # OP-IMM
            aa = x[rs1]
            if f3 == 0:
                val = (aa + imm_i) & MASK64
            elif f3 == 2:
                val = int(_sext(aa, 64) < imm_i)
            elif f3 == 3:
                val = int(aa < (imm_i & MASK64))
            elif f3 == 4:
                val = (aa ^ (imm_i & MASK64)) & MASK64
            elif f3 == 6:
                val = (aa | (imm_i & MASK64)) & MASK64
            elif f3 == 7:
                val = (aa & (imm_i & MASK64)) & MASK64
            elif f3 == 1:
                if f7 & ~1:  # bit 25 = shamt[5]; bits 26..31 must be 0
                    raise ModelFault("bad slli")
                val = (aa << sh) & MASK64
            elif f3 == 5:
                if f7 & ~1 == 0x00:  # SRLI (bit 25 = shamt[5])
                    val = aa >> sh
                elif f7 & ~1 == 0x20:  # SRAI
                    val = (_sext(aa, 64) >> sh) & MASK64
                else:
                    raise ModelFault("bad srxi")
            else:
                raise ModelFault("bad opimm")
        elif op == 0x33:  # OP
            aa, b = x[rs1], x[rs2]
            if f3 == 0 and f7 == 0x00:
                val = (aa + b) & MASK64
            elif f3 == 0 and f7 == 0x20:
                val = (aa - b) & MASK64
            elif f3 == 1 and f7 == 0x00:
                val = (aa << (b & 63)) & MASK64
            elif f3 == 2 and f7 == 0x00:
                val = int(_sext(aa, 64) < _sext(b, 64))
            elif f3 == 3 and f7 == 0x00:
                val = int(aa < b)
            elif f3 == 4 and f7 == 0x00:
                val = aa ^ b
            elif f3 == 5 and f7 == 0x00:
                val = aa >> (b & 63)
            elif f3 == 5 and f7 == 0x20:
                val = (_sext(aa, 64) >> (b & 63)) & MASK64
            elif f3 == 6 and f7 == 0x00:
                val = aa | b
            elif f3 == 7 and f7 == 0x00:
                val = aa & b
            else:
                raise ModelFault("bad op")
        elif op == 0x1B:  # OP-IMM-32
            aa = x[rs1]
            if f3 == 0:  # ADDIW (full imm[11:0]; no funct7 constraint)
                val = _sext((aa + imm_i) & MASK32, 32) & MASK64
            elif f3 == 1 and f7 == 0:
                assert sh <= 31
                val = _sext((aa & MASK32) << sh, 32) & MASK64
            elif f3 == 5 and f7 == 0x00:
                assert sh <= 31
                val = _sext((aa & MASK32) >> sh, 32) & MASK64
            elif f3 == 5 and f7 == 0x20:
                assert sh <= 31
                val = _sext(_sext(aa, 32) >> sh, 32) & MASK64
            else:
                raise ModelFault("bad opimm32")
        elif op == 0x3B:  # OP-32
            aa, b = x[rs1], x[rs2]
            if f3 == 0 and f7 == 0x00:
                val = _sext((aa + b) & MASK32, 32) & MASK64
            elif f3 == 0 and f7 == 0x20:
                val = _sext((aa - b) & MASK32, 32) & MASK64
            elif f3 == 1 and f7 == 0x00:
                val = _sext((aa & MASK32) << (b & 31), 32) & MASK64
            elif f3 == 5 and f7 == 0x00:
                val = _sext((aa & MASK32) >> (b & 31), 32) & MASK64
            elif f3 == 5 and f7 == 0x20:
                val = _sext(_sext(aa, 32) >> (b & 31), 32) & MASK64
            else:
                raise ModelFault("bad op32")
        elif op == 0x0F:  # FENCE
            pass
        elif w == ECALL:
            self.ecall()
        elif w == EBREAK:
            raise ModelFault("ebreak")
        else:
            raise ModelFault("bad word %#010x" % w)

        if val is not None and rd != 0:
            x[rd] = val & MASK64
        if npc >= 1 << 32:
            raise ModelFault("target above 2^32")
        self.pc = npc & MASK32
        self.retired += 1

    def run(self, max_cycles=50_000_000):
        while not self.halted:
            if self.retired >= max_cycles:
                raise ModelFault("cycle limit")
            self.step()
        return bytes(self.out), self.retired


# ---------------------------------------------------------------------------
# Battery guest definitions
# ---------------------------------------------------------------------------

TEXT_BASE = 0x10000
DATA_BASE = 0x20000


def data_bytes(n, salt=0x5A):
    return bytes(((i * 37 + salt * 11 + 0x5D) & 0xFF) or 0x61 for i in range(n))


GUESTS = {}


def guest(name, covers):
    def deco(fn):
        GUESTS[name] = (fn, covers)
        return fn

    return deco


# --- (a) LARGE code: push a_rom past every manifest workload (max 13) ------


def bigcode_filler(count):
    """`count` DISTINCT single-row instructions (valid RV64I encodings)."""
    words = []
    seen = set()

    def make(i, n):
        # full (rd, rs1, imm|shamt) enumeration from attempt index n —
        # guaranteed to find a fresh word (the 27x27x{32,64} space per op is
        # far larger than count/12; earlier salt-orbit schemes exhausted).
        k = i % 12
        rd = 5 + (n % 27)
        rs1 = 5 + ((n // 27) % 27)
        v = n // 729
        imm = ((v * 13 + k * 37 + i) % 4096) - 2048
        sh = (v * 7 + k + i) % 64
        sh5 = sh % 32
        return [
            ADDI(rd, rs1, imm),
            XORI(rd, rs1, imm),
            ORI(rd, rs1, imm),
            ANDI(rd, rs1, imm),
            SLTI(rd, rs1, imm),
            SLTIU(rd, rs1, imm),
            SLLI(rd, rs1, sh),
            SRLI(rd, rs1, sh),
            SRAI(rd, rs1, sh),
            SLLIW(rd, rs1, sh5),
            SRLIW(rd, rs1, sh5),
            SRAIW(rd, rs1, sh5),
        ][k]

    for i in range(count):
        n = 0
        w = make(i, 0)
        while w in seen:
            n += 1
            w = make(i, n)
        assert isinstance(w, int)
        seen.add(w)
        words.append(w)
    return words


@guest("fresh-bigcode-dead", "a_rom=14 (>8192 expansion rows, past keccak's 13); executed trace tiny, T=4096")
def g_bigcode_dead():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(XOR(S0, S0, S1), XOR(A4, A4, A5), XOR(S0, S0, A4))
    for _ in range(6):
        a.emit(SLLI(S0, S0, 7), XORI(S0, S0, 99), SRLI(S0, S0, 3), ADDI(S0, S0, 1))
    emit64(a, S0)
    emit64(a, A4)
    exit0(a)
    filler = bigcode_filler(8500)
    segs = [
        (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
        (TEXT_BASE + 0x100000, PF_X | PF_R, words_blob(filler), 4 * len(filler)),
    ]
    return build_elf(TEXT_BASE, segs)


@guest("fresh-bigcode-run", "a_rom=14 fully executed straight line; natural T=2^14")
def g_bigcode_run():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(*bigcode_filler(8400))
    a.emit(XOR(T0, S0, S1), XOR(T1, A4, A5), XOR(T2, T0, T1))
    for _ in range(8):
        a.emit(XOR(T2, T2, S0), ADDI(T2, T2, 7), SRLI(T2, T2, 5), XORI(T2, T2, 0x2A))
    emit64(a, T2)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


@guest("fresh-bigcode15-dead", "a_rom=15 (>16k expansion rows, two past keccak's 13); tiny executed trace")
def g_bigcode15_dead():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(XOR(S0, S0, S1), XOR(A4, A4, A5), XOR(S0, S0, A4))
    for _ in range(6):
        a.emit(SLLI(S0, S0, 5), XORI(S0, S0, 77), SRLI(S0, S0, 3), ADDI(S0, S0, 1))
    emit64(a, S0)
    emit64(a, A4)
    exit0(a)
    filler = bigcode_filler(17000)
    segs = [
        (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
        (TEXT_BASE + 0x100000, PF_X | PF_R, words_blob(filler), 4 * len(filler)),
    ]
    return build_elf(TEXT_BASE, segs)


# --- (b) initialized PT_LOAD DATA segments ---------------------------------


@guest("fresh-dataseg-init", "nonzero .data read via every width BEFORE any write")
def g_dataseg_init():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T0, DATA_BASE)
    a.emit(XORI(T1, X0, 0))
    for off in [0, 1, 3, 7, 9, 15, 17, 21, 31, 33, 47, 57, 63]:
        a.emit(ADDI(T2, T0, off))
        a.emit(LOAD(LB, T3, T2, 0), XOR(T1, T1, T3))
        a.emit(LOAD(LBU, T3, T2, 0), XOR(T1, T1, T3))
    for off in [2, 6, 10, 14, 30, 46, 62]:
        a.emit(ADDI(T2, T0, off))
        a.emit(LOAD(LH, T3, T2, 0), XOR(T1, T1, T3))
        a.emit(LOAD(LHU, T3, T2, 0), XOR(T1, T1, T3))
    for off in [4, 12, 20, 28, 44, 52, 60]:
        a.emit(ADDI(T2, T0, off))
        a.emit(LOAD(LW, T3, T2, 0), XOR(T1, T1, T3))
        a.emit(LOAD(LWU, T3, T2, 0), XOR(T1, T1, T3))
    a.emit(ADDI(T2, T0, 8), LOAD(LD, T3, T2, 0), XOR(T1, T1, T3))
    a.emit(ADDI(T2, T0, 56), LOAD(LD, T3, T2, 0), XOR(T1, T1, T3))
    a.emit(ADDI(T2, T0, 32), LOAD(LD, T3, T2, 0), XOR(T1, T1, T3))
    a.emit(XOR(T1, T1, S0), ADD(T1, T1, S1))
    emit64(a, T1)
    exit0(a)
    return build_elf(
        TEXT_BASE,
        [
            (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
            (DATA_BASE, PF_R | PF_W, data_bytes(64), 64),
        ],
    )


@guest("fresh-dataseg-multi", "two initialized data segs + BSS tails, read both before write")
def g_dataseg_multi():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T0, 0x20000)
    load_const(a, T1, 0x40000)
    a.emit(XORI(T2, X0, 0))
    a.emit(ADDI(T2, T2, 0))
    a.emit(LOAD(LD, T3, T0, 0), XOR(T2, T2, T3))
    a.emit(LOAD(LD, T3, T0, 24), XOR(T2, T2, T3))
    a.emit(LOAD(LD, T3, T1, 0), XOR(T2, T2, T3))
    a.emit(LOAD(LD, T3, T1, 32), XOR(T2, T2, T3))
    a.emit(LOAD(LWU, T3, T1, 12), XOR(T2, T2, T3))
    a.emit(LOAD(LBU, T3, T1, 63), XOR(T2, T2, T3))
    a.emit(LOAD(LD, T3, T0, 64), ADD(T2, T2, T3))  # BSS zero
    a.emit(SD(T0, S0, 72))
    a.emit(LOAD(LD, T3, T0, 72), XOR(T2, T2, T3))
    a.emit(XOR(T2, T2, A4), ADD(T2, T2, A5))
    emit64(a, T2)
    exit0(a)
    return build_elf(
        TEXT_BASE,
        [
            (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
            (0x20000, PF_R | PF_W, data_bytes(64), 128),
            (0x40000, PF_R | PF_W, data_bytes(64, salt=0xC3), 96),
        ],
    )


@guest("fresh-mem-bss", "BSS store/load, far BSS zero reads, unmapped low+high reads -> 0")
def g_mem_bss():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T0, 0x30000)
    a.emit(SD(T0, S0, 0))
    a.emit(LOAD(LD, T1, T0, 0))
    a.emit(SH(T0, S1, 8))
    a.emit(LOAD(LHU, T2, T0, 8))
    a.emit(SB(T0, A4, 10))
    a.emit(LOAD(LB, T3, T0, 10))
    a.emit(LOAD(LD, T3, T0, 0x800))  # BSS far zero
    a.emit(XOR(T1, T1, T2), XOR(T1, T1, T3))
    load_const(a, T0, 0x1000)
    a.emit(LOAD(LD, T2, T0, 0), XOR(T1, T1, T2))  # unmapped low -> 0
    load_const(a, T0, 0x7FFFFF00)
    a.emit(LOAD(LD, T2, T0, 0), XOR(T1, T1, T2))  # unmapped high -> 0
    emit64(a, T1)
    exit0(a)
    return build_elf(
        TEXT_BASE,
        [
            (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
            (0x30000, PF_R | PF_W, b"", 0x1000),
        ],
    )


# --- (c) every ECALL edge ---------------------------------------------------


@guest("fresh-ecall-read", "ECALL 2 offsets 0,8,16,24,25,29,31,32,33,100,4095,0xffffffff")
def g_ecall_read():
    a = Asm(TEXT_BASE)
    for off in [0, 8, 16, 24, 25, 29, 31, 32, 33, 100, 4095, 0xFFFFFFFF]:
        read_word(a, off, T0)
        emit64(a, T0)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


@guest("fresh-ecall-write", "ECALL 3 lengths 1..8 on every seed word; ECALL 1 length probe")
def g_ecall_write():
    a = Asm(TEXT_BASE)
    seed_words(a)
    for reg in (S0, S1, A4, A5):
        for n in range(1, 9):
            emit_n(a, reg, n)
    a.emit(ADDI(A7, X0, 1), ECALL, ADDI(T0, A0, 0))
    emit64(a, T0)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


# --- (d) dense shifts --------------------------------------------------------


@guest("fresh-shift-imm", "SLLI/SRLI/SRAI shamt 0,1,31,63; W-imm forms 0,1,15,31")
def g_shift_imm():
    a = Asm(TEXT_BASE)
    seed_words(a)
    cases = [
        (SLLI, 0), (SLLI, 1), (SLLI, 31), (SLLI, 63),
        (SRLI, 0), (SRLI, 1), (SRLI, 31), (SRLI, 63),
        (SRAI, 0), (SRAI, 1), (SRAI, 31), (SRAI, 63),
        (SLLIW, 0), (SLLIW, 1), (SLLIW, 15), (SLLIW, 31),
        (SRLIW, 0), (SRLIW, 1), (SRLIW, 15), (SRLIW, 31),
        (SRAIW, 0), (SRAIW, 1), (SRAIW, 15), (SRAIW, 31),
    ]
    for i, (f, sh) in enumerate(cases):
        src = S0 if i % 2 == 0 else S1
        a.emit(f(T0, src, sh))
        emit64(a, T0)
    a.emit(SLLI(T1, S0, 1), SRAI(T2, S1, 63), OR(T2, T2, T1))
    emit64(a, T2)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


@guest(
    "fresh-shift-reg",
    "SLL/SRL/SRA/SLLW/SRLW/SRAW by rs2 0,1,31,32,33,63,64,65,max (W masks &31) + seed-driven amounts",
)
def g_shift_reg():
    a = Asm(TEXT_BASE)
    seed_words(a)
    amts = [0, 1, 31, 32, 33, 63, 64, 65, 0xFFFFFFFF]
    kinds = [SLL, SRL, SRA, SLLW, SRLW, SRAW]
    for f in kinds:
        for amt in amts:
            load_const(a, T1, amt)
            a.emit(f(T0, S0, T1))
            emit64(a, T0)
    for f in kinds:
        a.emit(f(T0, S1, S0))
        emit64(a, T0)
        a.emit(f(T0, S0, S1))
        emit64(a, T0)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


# --- (e) sub-word loads/stores ----------------------------------------------


@guest("fresh-loadkinds", "LB/LBU/LH/LHU/LW/LWU/LD over sign-heavy data incl. odd byte offsets")
def g_loadkinds():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T0, DATA_BASE)
    a.emit(OR(S0, S0, S1))
    # set byte7 + byte0 sign bits: 0x8000000000000080
    a.emit(LUI(T1, 0x80000), SLLI(T1, T1, 32), ADDI(T1, T1, 0x80))
    a.emit(OR(S0, S0, T1))
    a.emit(SD(T0, S0, 0))
    for off in [0, 1, 2, 3, 4, 5, 6, 7]:
        a.emit(ADDI(T3, T0, off))
        a.emit(LOAD(LB, T2, T3, 0))
        emit64(a, T2)
        a.emit(LOAD(LBU, T2, T3, 0))
        emit64(a, T2)
    for off in [0, 2, 4, 6]:
        a.emit(ADDI(T3, T0, off))
        a.emit(LOAD(LH, T2, T3, 0))
        emit64(a, T2)
        a.emit(LOAD(LHU, T2, T3, 0))
        emit64(a, T2)
    for off in [0, 4]:
        a.emit(ADDI(T3, T0, off))
        a.emit(LOAD(LW, T2, T3, 0))
        emit64(a, T2)
        a.emit(LOAD(LWU, T2, T3, 0))
        emit64(a, T2)
    a.emit(LOAD(LD, T2, T0, 0))
    emit64(a, T2)
    exit0(a)
    return build_elf(
        TEXT_BASE,
        [
            (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
            (DATA_BASE, PF_R | PF_W, data_bytes(32), 32),
        ],
    )


@guest("fresh-store-roundtrip", "SB/SH/SW/SD at odd+2mod4 offsets over nonzero init, LD readback")
def g_store_roundtrip():
    a = Asm(TEXT_BASE)
    seed_words(a)
    load_const(a, T0, DATA_BASE)
    a.emit(ADDI(T2, T0, 1), SB(T2, S0, 0))  # SB at odd offset 1
    a.emit(ADDI(T2, T0, 9), SB(T2, S1, 0))  # SB at odd offset 9
    a.emit(ADDI(T2, T0, 2), SH(T2, A4, 0))  # SH at offset 2
    a.emit(ADDI(T2, T0, 10), SH(T2, A5, 0))  # SH at offset 10
    a.emit(SW(T0, S0, 12))
    a.emit(SW(T0, S1, 20))
    a.emit(SD(T0, A4, 24))
    a.emit(SD(T0, A5, 32))
    for off in [0, 8, 16, 24, 32]:
        a.emit(LOAD(LD, T1, T0, off))
        emit64(a, T1)
    exit0(a)
    return build_elf(
        TEXT_BASE,
        [
            (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
            (DATA_BASE, PF_R | PF_W, data_bytes(64), 64),
        ],
    )


# --- (f) control flow --------------------------------------------------------


@guest("fresh-jump-chain", "JAL/JALR chains, nested call/return, computed la targets, tail jumps")
def g_jump_chain():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(XOR(T2, S0, S1))
    a.jal(RA, "fn1")
    a.emit(ADD(T2, T2, T1))
    a.la(T0, "fn2")
    a.emit(JALR(RA, T0, 0))
    a.emit(ADD(T2, T2, T1))
    a.jal(X0, "done")
    a.label("fn1")
    a.emit(XORI(T1, T2, -1), ADDI(T1, T1, 3))
    a.emit(JALR(X0, RA, 0))
    a.label("fn2")
    a.emit(XOR(T1, T2, S0), XOR(T1, T1, S1))
    a.la(T0, "fn3")
    a.emit(JALR(X0, T0, 0))  # tail call fn3 (rd=x0: no return addr push)
    a.label("fn3")
    a.emit(ADDI(T1, T1, 7))
    a.emit(JALR(X0, RA, 0))  # returns to fn2's CALLER (ra intact through tail call)
    a.label("done")
    emit64(a, T2)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


@guest("fresh-branch-cmp", "all 6 branches taken/not-taken; BLTU/BGEU on 0/1/min/max patterns + backward loop")
def g_branch_cmp():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(ADDI(T3, X0, 0))
    pairs = [
        (0, 1), (1, 0), (0, 0), (1, 1),
        (0xFFFFFFFFFFFFFFFF, 0), (0, 0xFFFFFFFFFFFFFFFF),
        (0x8000000000000000, 1), (1, 0x8000000000000000),
    ]
    for (u, v) in pairs:
        load_const(a, T0, u)
        load_const(a, T1, v)
        for f3, nm in [(0, "beq"), (1, "bne"), (4, "blt"), (5, "bge"), (6, "bltu"), (7, "bgeu")]:
            tk, af = f"tk{u:x}_{v:x}_{nm}", f"af{u:x}_{v:x}_{nm}"
            a.branch(f3, T0, T1, tk)
            a.jal(X0, af)
            a.label(tk)
            a.emit(ADDI(T3, T3, 1))
            a.label(af)
    # seed-driven BLTU/BGEU with data movement
    a.branch(6, S0, S1, "bltu_t")
    a.emit(ADDI(T2, X0, 0))
    a.jal(X0, "bltu_e")
    a.label("bltu_t")
    a.emit(ADDI(T2, X0, 1))
    a.label("bltu_e")
    a.emit(ADD(T3, T3, T2))
    a.branch(7, S0, S1, "bgeu_t")
    a.emit(ADDI(T2, X0, 0))
    a.jal(X0, "bgeu_e")
    a.label("bgeu_t")
    a.emit(ADDI(T2, X0, 1))
    a.label("bgeu_e")
    a.emit(ADD(T3, T3, T2))
    # backward-branch loop: popcount-ish of seed word 0
    a.emit(ADDI(T0, S0, 0), ADDI(T4, X0, 0))
    a.label("loop")
    a.emit(ANDI(T1, T0, 1), ADD(T4, T4, T1), SRLI(T0, T0, 1))
    a.branch(1, T0, X0, "loop")
    a.emit(ADD(T3, T3, T4))
    a.emit(XOR(T3, T3, A4), ADD(T3, T3, A5))
    emit64(a, T3)
    exit0(a)
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


# --- (g) halts at varied N ---------------------------------------------------


def halt_loop_asm(trips, pad):
    a = Asm(TEXT_BASE)
    read_word(a, 0, T0)
    read_word(a, 8, T1)
    a.emit(XOR(T0, T0, T1), ADDI(T2, X0, 0), ADDI(T3, X0, 0))
    for _ in range(pad):
        a.emit(NOP)
    load_const(a, T4, trips)
    a.branch(0, T4, X0, "done")  # beqz: pre-tested loop
    a.label("loop")
    a.emit(ADDI(T2, T2, 1))
    a.emit(XOR(T0, T0, T2))
    a.emit(ANDI(T1, T0, 0x3F))
    a.emit(SUB(T1, X0, T1))
    a.emit(ADD(T3, T3, T1))
    a.emit(SLTU(A5, T3, T2))
    a.emit(ADDI(T4, T4, -1))
    a.branch(1, T4, X0, "loop")
    a.label("done")
    a.emit(XOR(T3, T3, T0))
    emit64(a, T3)
    exit0(a)
    return a


def _mk_asm(a):
    return build_elf(TEXT_BASE, [(TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob()))])


def _tune_halt(target):
    """Asm whose model retired count is exactly `target` (pad NOPs + trips)."""
    base0 = VM(_mk_asm(halt_loop_asm(0, 0)), b"\0" * 32).run()[1]
    base1 = VM(_mk_asm(halt_loop_asm(1, 0)), b"\0" * 32).run()[1]
    body = base1 - base0
    for pad in range(8):
        rem = target - base0 - pad
        if rem >= 0 and rem % body == 0:
            a = halt_loop_asm(rem // body, pad)
            got = VM(_mk_asm(a), b"\0" * 32).run()[1]
            assert got == target, (got, target)
            return a
    raise AssertionError(f"cannot hit {target}")


@guest("fresh-halt-tiny", "halts at ~20 retired; proved at the T=4096 floor")
def g_halt_tiny():
    a = Asm(TEXT_BASE)
    read_word(a, 0, T0)
    a.emit(
        ADDI(T1, T0, 1), XORI(T2, T0, 0x55), AND(T3, T1, T2),
        ADD(T3, T3, T0), SRLI(T3, T3, 2), ADDI(T3, T3, -7),
    )
    emit64(a, T3)
    exit0(a)
    return _mk_asm(a)


@guest("fresh-halt-4095", "retires exactly 4095 (just under the 4096 floor)")
def g_halt_4095():
    return _mk_asm(_tune_halt(4095))


@guest("fresh-halt-4096", "retires exactly 4096 (equal to the floor)")
def g_halt_4096():
    return _mk_asm(_tune_halt(4096))


@guest("fresh-halt-8200", "retires exactly 8200 -> natural T=2^14")
def g_halt_8200():
    return _mk_asm(_tune_halt(8200))


# --- layout edges ------------------------------------------------------------


@guest("fresh-entry-mid", "entry mid-X-segment; second X segment reached by JALR")
def g_entry_mid():
    a = Asm(TEXT_BASE)
    a.emit(NOP, NOP, NOP, NOP)  # before entry: never executed
    seed_words(a)
    a.emit(XOR(T0, S0, S1))
    load_const(a, T1, TEXT_BASE + 0x100000)
    a.emit(JALR(RA, T1, 0))
    a.emit(XOR(T0, T0, T1), ADD(T0, T0, A4))
    emit64(a, T0)
    exit0(a)
    h = Asm(TEXT_BASE + 0x100000)
    h.emit(XORI(T1, T0, 0x2A), ADDI(T1, T1, 11), JALR(X0, RA, 0))
    return build_elf(
        TEXT_BASE + 16,
        [
            (TEXT_BASE, PF_X | PF_R, a.blob(), len(a.blob())),
            (TEXT_BASE + 0x100000, PF_X | PF_R, h.blob(), len(h.blob())),
        ],
    )


@guest("fresh-xseg-gaps", "three X segments with gaps; cross-segment JAL + computed JALR")
def g_xseg_gaps():
    labels = {}
    a = Asm(0x10000, labels)
    b = Asm(0x14000, labels)
    c = Asm(0x18000, labels)
    seed_words(a)
    a.emit(XOR(T2, S0, S1))
    a.jal(RA, "segB_fn")
    a.emit(ADD(T2, T2, T1))
    a.jal(X0, "segC")
    b.label("segB_fn")
    b.emit(ADDI(T1, T2, 3), XORI(T1, T1, 0x5A))
    b.emit(JALR(X0, RA, 0))
    c.label("segC")
    c.emit(XOR(T2, T2, A4), ADD(T2, T2, A5))
    emit64(c, T2)
    exit0(c)
    for asm in (a, b, c):
        asm.scan()
    return build_elf(
        0x10000,
        [
            (0x10000, PF_X | PF_R, a.blob(), len(a.blob())),
            (0x14000, PF_X | PF_R, b.blob(), len(b.blob())),
            (0x18000, PF_X | PF_R, c.blob(), len(c.blob())),
        ],
    )


@guest("fresh-alu-all", "every OP + OP-IMM instruction on seed operands and edge immediates")
def g_alu_all():
    a = Asm(TEXT_BASE)
    seed_words(a)
    for f in (ADD, SUB, SLL, SLT, SLTU, XOR, SRL, SRA, OR, AND, ADDW, SUBW):
        a.emit(f(T0, S0, S1))
        emit64(a, T0)
        a.emit(f(T0, S1, S0))
        emit64(a, T0)
    for imm in (-2048, -1, 0, 1, 2047):
        for f in (ADDI, SLTI, SLTIU, XORI, ORI, ANDI, ADDIW):
            a.emit(f(T0, S0, imm))
            emit64(a, T0)
    a.emit(SLLI(T0, S0, 1), ADDIW(T0, T0, 0))
    emit64(a, T0)
    a.emit(FENCE)  # explicit FENCE no-op coverage
    exit0(a)
    return _mk_asm(a)


@guest("fresh-lui-auipc", "LUI hi addrs incl. near-2^31, AUIPC-derived absolute pointer, stores there")
def g_lui_auipc():
    a = Asm(TEXT_BASE)
    seed_words(a)
    a.emit(LUI(T0, 0xFFF00))       # sext -> 0xffffffff_fff00000; addr 0xfff00000
    a.emit(SD(T0, S0, 0))
    a.emit(LOAD(LD, T1, T0, 0))
    a.emit(LUI(T0, 0x7FFF8))       # 0x7fff8000
    a.emit(SW(T0, S1, 0))
    a.emit(LOAD(LWU, T2, T0, 0))
    a.emit(XOR(T1, T1, T2))
    # AUIPC difference: absolute pointer independent of code position
    a.emit(AUIPC(T3, 0))           # t3 = pc
    a.emit(AUIPC(T4, 0x11))        # t4 = pc + 0x11004 (auipc pair 4B apart)
    a.emit(SUB(T4, T4, T3), ADDI(T4, T4, -4))  # t4 = 0x11000
    a.emit(SD(T4, S0, 0))          # store at 0x11000 (unmapped -> sparse)
    a.emit(LOAD(LD, T2, T4, 0))
    a.emit(XOR(T1, T1, T2))
    a.emit(XOR(T1, T1, A4), ADD(T1, T1, A5))
    emit64(a, T1)
    exit0(a)
    return _mk_asm(a)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def cmd_gen(outdir):
    os.makedirs(outdir, exist_ok=True)
    for name, (fn, _covers) in GUESTS.items():
        elf = fn()
        with open(os.path.join(outdir, name + ".elf"), "wb") as f:
            f.write(elf)
        print(f"{name}\t{len(elf)}")


def cmd_expect(elf_path, seedhex):
    seed = bytes.fromhex(seedhex)
    assert len(seed) == 32
    elf = open(elf_path, "rb").read()
    out, retired = VM(elf, seed).run()
    print(out.hex() + " " + str(retired))


def cmd_list():
    for name, (_fn, covers) in GUESTS.items():
        print(f"{name}\t{covers}")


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
