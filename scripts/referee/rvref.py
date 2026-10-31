#!/usr/bin/env python3
"""Referee item 3: independent RV64I reference interpreter (commission ABI text
only) + adversarial guest battery. Every guest must either prove+verify with
output == model, or fail cleanly (nonzero exit, no panic, no proof file)."""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from rvasm import asm, write_elf

M64 = (1 << 64) - 1

def sext32(v):
    v &= 0xFFFFFFFF
    return (v | 0xFFFFFFFF00000000) if v & 0x80000000 else v

class Fault(Exception): pass

class VM:
    def __init__(self, segs, entry, max_cycles=1 << 22):
        # segs: (vaddr, flags, filebytes, memsz)
        self.xsegs = [(v, b) for (v, f, b, m) in segs if f & 1]
        self.mem_init = {}
        for (v, f, b, m) in segs:
            for i, by in enumerate(b): self.mem_init[v + i] = by
        self.mem = dict(self.mem_init)
        self.x = [0] * 32
        self.x[2] = 0xfffff000
        self.pc = entry
        self.out = bytearray()
        self.cycles = 0
        self.input = b"\0" * 32
        self.max_cycles = max_cycles
        self.halted = False

    def rd_byte(self, a):
        if a >= 2**32: raise Fault("load above 2^32")
        return self.mem.get(a, 0)

    def wr_byte(self, a, v):
        if a >= 2**32: raise Fault("store above 2^32")
        for (xv, xb) in self.xsegs:
            if xv <= a < xv + len(xb): raise Fault("store into instruction memory")
        self.mem[a] = v & 0xFF

    def fetch(self, pc):
        if pc % 4: raise Fault("misaligned fetch")
        if pc >= 2**32: raise Fault("fetch above 2^32")
        for (xv, xb) in self.xsegs:
            if xv <= pc < xv + len(xb) and (pc - xv) % 4 == 0 and pc + 4 <= xv + len(xb):
                return struct.unpack_from("<I", xb, pc - xv)[0]
        raise Fault(f"fetch outside instruction memory @{pc:#x}")

    def load(self, addr, n):
        if addr % n: raise Fault("misaligned load")
        v = int.from_bytes(bytes(self.rd_byte(addr + i) for i in range(n)), "little")
        return v

    def store(self, addr, n, val):
        if addr % n: raise Fault("misaligned store")
        for i in range(n): self.wr_byte(addr + i, (val >> (8 * i)) & 0xFF)

    def step(self):
        w = self.fetch(self.pc)
        self.cycles += 1
        if self.cycles > self.max_cycles: raise Fault("cycle budget")
        op = w & 0x7F
        rd = (w >> 7) & 31
        f3 = (w >> 12) & 7
        rs1 = (w >> 15) & 31
        rs2 = (w >> 20) & 31
        f7 = w >> 25
        imm_i = w >> 20 if not (w & 0x80000000) else (w >> 20) - (1 << 12)
        nxt = self.pc + 4
        if w == 0x00000073:  # ECALL
            a7 = self.x[17]
            if a7 == 1: self.x[10] = 32
            elif a7 == 2:
                off = self.x[10]
                self.x[10] = int.from_bytes(self.input[off:off + 8].ljust(8, b"\0"), "little") if off < 32 else 0
            elif a7 == 3:
                n = self.x[11]
                if not 1 <= n <= 8: raise Fault("ecall3 bad len")
                if len(self.out) + n > 1 << 20: raise Fault("ecall3 output cap")
                self.out += (self.x[10] & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
            elif a7 == 93:
                if self.x[10] != 0: raise Fault("exit nonzero")
                self.halted = True
                return
            else:
                raise Fault(f"unknown ecall {a7}")
        elif w == 0x00100073: raise Fault("ebreak")
        elif w == 0x0FF0000F: pass  # fence nop
        elif op == 0x13:  # OP-IMM
            if f3 == 0: self.x[rd] = (self.x[rs1] + imm_i) & M64
            elif f3 == 1:  # SLLI
                sh = (w >> 20) & 0x3F
                if (w >> 26) & 0x3F: raise Fault("bad slli")
                self.x[rd] = (self.x[rs1] << sh) & M64
            elif f3 == 5:
                sh = (w >> 20) & 0x3F
                hi6 = w >> 26
                if hi6 == 0x00: self.x[rd] = self.x[rs1] >> sh
                elif hi6 == 0x10:
                    v = self.x[rs1]
                    self.x[rd] = ((v >> sh) | (((M64 << (64 - sh)) & M64) if (v >> 63) and sh else 0)) if sh else v
                else: raise Fault("bad shift imm")
            elif f3 == 2: self.x[rd] = 1 if (self.x[rs1] ^ (1 << 63)) < ((imm_i & M64) ^ (1 << 63)) else 0
            elif f3 == 3: self.x[rd] = 1 if self.x[rs1] < (imm_i & M64) else 0
            elif f3 == 4: self.x[rd] = self.x[rs1] ^ (imm_i & M64)
            elif f3 == 6: self.x[rd] = self.x[rs1] | (imm_i & M64)
            elif f3 == 7: self.x[rd] = self.x[rs1] & (imm_i & M64)
        elif op == 0x33:  # OP
            a, b = self.x[rs1], self.x[rs2]
            key = (f7 & 0x20, f3)
            if (f7, f3) == (0, 0): self.x[rd] = (a + b) & M64
            elif (f7, f3) == (0x20, 0): self.x[rd] = (a - b) & M64
            elif (f7, f3) == (0, 1): self.x[rd] = (a << (b & 63)) & M64
            elif (f7, f3) == (0, 5): self.x[rd] = a >> (b & 63)
            elif (f7, f3) == (0x20, 5):
                s = b & 63
                self.x[rd] = ((a >> s) | (((M64 << (64 - s)) & M64) if (a >> 63) and s else 0)) if s else a
            elif (f7, f3) == (0, 2): self.x[rd] = 1 if (a ^ (1 << 63)) < (b ^ (1 << 63)) else 0
            elif (f7, f3) == (0, 3): self.x[rd] = 1 if a < b else 0
            elif (f7, f3) == (0, 4): self.x[rd] = a ^ b
            elif (f7, f3) == (0, 6): self.x[rd] = a | b
            elif (f7, f3) == (0, 7): self.x[rd] = a & b
            elif (f7, f3) == (0x20, 0) and op == 0x3B: self.x[rd] = (a - b) & 0xFFFFFFFF
            else: raise Fault(f"bad R op {f7:#x}/{f3}")
        elif op == 0x1B:  # OP-IMM-32
            if f3 == 0: self.x[rd] = (self.x[rs1] + imm_i) & 0xFFFFFFFF
            elif f3 == 1 and (w >> 25) == 0: self.x[rd] = (self.x[rs1] << ((w >> 20) & 31)) & 0xFFFFFFFF
            elif f3 == 5 and (w >> 25) == 0: self.x[rd] = (self.x[rs1] & 0xFFFFFFFF) >> ((w >> 20) & 31)
            elif f3 == 5 and (w >> 25) == 0x20:
                a = self.x[rs1] & 0xFFFFFFFF
                if a & 0x80000000: a -= 1 << 32
                self.x[rd] = a >> ((w >> 20) & 31)
            else: raise Fault("bad op-imm-32")
            self.x[rd] = sext32(self.x[rd])
        elif op == 0x3B:  # OP-32
            a, b = self.x[rs1], self.x[rs2]
            if (f7, f3) == (0, 0): self.x[rd] = (a + b) & 0xFFFFFFFF
            elif (f7, f3) == (0x20, 0): self.x[rd] = (a - b) & 0xFFFFFFFF
            elif (f7, f3) == (0, 1): self.x[rd] = (a << (b & 31)) & 0xFFFFFFFF
            elif (f7, f3) == (0, 5): self.x[rd] = (a & 0xFFFFFFFF) >> (b & 31)
            elif (f7, f3) == (0x20, 5):
                a &= 0xFFFFFFFF
                if a & 0x80000000: a -= 1 << 32
                self.x[rd] = a >> (b & 31)
            else: raise Fault("bad op-32")
            self.x[rd] = sext32(self.x[rd])
        elif op == 0x03:  # LOADS
            n = {0: 1, 1: 2, 2: 4, 3: 8}[f3 & 3]
            v = self.load((self.x[rs1] + imm_i) & M64, n)
            if f3 >= 4:  # unsigned
                pass
            elif n == 1 and (v & 0x80): v |= 0xFFFFFFFFFFFFFF00
            elif n == 2 and (v & 0x8000): v |= 0xFFFFFFFFFFFF0000
            elif n == 4 and (v & 0x80000000): v |= 0xFFFFFFFF00000000
            self.x[rd] = v & M64
        elif op == 0x23:  # STORES
            imm = ((w >> 25) << 5) | ((w >> 7) & 31)
            if imm & 0x800: imm -= 1 << 12
            n = {0: 1, 1: 2, 2: 4, 3: 8}[f3]
            self.store((self.x[rs1] + imm) & M64, n, self.x[rs2])
        elif op == 0x37: self.x[rd] = sext32(w & 0xFFFFF000)
        elif op == 0x17: self.x[rd] = (self.pc + sext32(w & 0xFFFFF000)) & M64
        elif op == 0x6F:
            imm = ((w >> 31) << 20) | (((w >> 12) & 0xFF) << 12) | (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3FF) << 1)
            if imm & 0x100000: imm -= 1 << 21
            if rd: self.x[rd] = self.pc + 4
            nxt = self.pc + imm
        elif op == 0x67:  # JALR
            t = (self.x[rs1] + imm_i) & M64 & ~1
            if rd: self.x[rd] = self.pc + 4
            nxt = t
            if nxt % 4: raise Fault("jalr unaligned target")
        elif op == 0x63:  # BRANCH
            imm = (((w >> 31) & 1) << 12) | (((w >> 7) & 1) << 11) | (((w >> 25) & 0x3F) << 5) | (((w >> 8) & 0xF) << 1)
            if imm & 0x1000: imm -= 1 << 13
            a, b = self.x[rs1], self.x[rs2]
            sa = a - (1 << 64) if a >> 63 else a
            sb = b - (1 << 64) if b >> 63 else b
            take = {0: a == b, 1: a != b, 4: sa < sb, 5: sa >= sb, 6: a < b, 7: a >= b}.get(f3)
            if take is None: raise Fault("bad branch")
            if take: nxt = self.pc + imm
        else:
            raise Fault(f"undecodable word {w:#x} @{self.pc:#x}")
        if rd: self.x[rd] &= M64
        self.x[0] = 0
        self.pc = nxt

    def run(self, inp):
        self.input = inp
        while not self.halted:
            self.step()
        return bytes(self.out)
