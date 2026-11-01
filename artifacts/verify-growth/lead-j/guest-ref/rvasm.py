#!/usr/bin/env python3
"""Referee RV64I assembler + ELF64 writer. Built from the commission's Guest
execution ABI alone: ET_EXEC, e_machine=243, e_flags=0, 56-byte phdrs,
nonoverlapping PT_LOAD below 2^32, PF_X = immutable instruction memory."""
import struct

REGS = {f"x{i}": i for i in range(32)}
ABI = {"zero": 0, "ra": 1, "sp": 2, "gp": 3, "tp": 4, "t0": 5, "t1": 6, "t2": 7,
       "s0": 8, "fp": 8, "s1": 9, "a0": 10, "a1": 11, "a2": 12, "a3": 13,
       "a4": 14, "a5": 15, "a6": 16, "a7": 17, "s2": 18, "s3": 19, "s4": 20,
       "s5": 21, "s6": 22, "s7": 23, "s8": 24, "s9": 25, "s10": 26, "s11": 27,
       "t3": 28, "t4": 29, "t5": 30, "t6": 31}
REGS.update(ABI)

def r(name):
    if isinstance(name, int): return name & 31
    return REGS[name]

def sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def imm_field(v, bits):
    v = sext(v, bits) & ((1 << bits) - 1) if bits < 32 else v & ((1 << bits) - 1)
    return v

def i_type(opcode, rd, f3, rs1, imm):
    imm = imm_field(imm, 12)
    return (imm << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((rd & 31) << 7) | opcode

def r_type(opcode, rd, f3, rs1, rs2, f7):
    return ((f7 & 0x7F) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((rd & 31) << 7) | opcode

def s_type(opcode, f3, rs1, rs2, imm):
    imm = imm_field(imm, 12)
    return ((imm >> 5) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | (((imm & 31)) << 7) | opcode

def b_type(f3, rs1, rs2, imm):
    imm = imm_field(imm, 13)
    return (((imm >> 12) & 1) << 31) | (((imm >> 5) & 0x3F) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | (((imm >> 1) & 0xF) << 8) | (((imm >> 11) & 1) << 7) | 0x63

def u_type(opcode, rd, imm20):
    return ((imm20 & 0xFFFFF) << 12) | ((rd & 31) << 7) | opcode

def j_type(rd, imm):
    imm = imm_field(imm, 21)
    return (((imm >> 20) & 1) << 31) | (((imm >> 1) & 0x3FF) << 21) | (((imm >> 11) & 1) << 20) | (((imm >> 12) & 0xFF) << 12) | ((rd & 31) << 7) | 0x6F

def asm(mn, *ops):
    m = mn.lower()
    if m == "ecall": return 0x00000073
    if m == "ebreak": return 0x00100073
    if m == "fence": return 0x0FF0000F
    if m == "nop": return i_type(0x13, 0, 0, 0, 0)
    if m in ("lui", "auipc"): return u_type(0x37 if m == "lui" else 0x17, r(ops[0]), ops[1] & 0xFFFFF)
    if m == "jal": return j_type(r(ops[0]), ops[1])
    if m == "jalr": return i_type(0x67, r(ops[0]), ops[2] if len(ops) > 2 else 0, r(ops[1]), ops[3] if len(ops) > 3 else 0)
    if m.startswith("b") and m in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
        f3 = {"beq": 0, "bne": 1, "blt": 4, "bge": 5, "bltu": 6, "bgeu": 7}[m]
        return b_type(f3, r(ops[1] if False else ops[0]), r(ops[1]), ops[2])
    loads = {"lb": (0, 0), "lh": (1, 0), "lw": (2, 0), "ld": (3, 0), "lbu": (0, 1), "lhu": (1, 1), "lwu": (2, 1)}
    if m in loads:
        f3, _ = loads[m]
        return i_type(0x03, r(ops[0]), f3, r(ops[2]), ops[1])
    if m in ("sb", "sh", "sw", "sd"):
        f3 = {"sb": 0, "sh": 1, "sw": 2, "sd": 3}[m]
        return s_type(0x23, f3, r(ops[2]), r(ops[0]), ops[1])
    itype = {"addi": (0x13, 0), "slti": (0x13, 2), "sltiu": (0x13, 3), "xori": (0x13, 4),
             "ori": (0x13, 6), "andi": (0x13, 7), "slli": (0x13, 1), "srli": (0x13, 5),
             "srai": (0x13, 5), "addiw": (0x1B, 0), "slliw": (0x1B, 1), "srliw": (0x1B, 5),
             "sraiw": (0x1B, 5), "jalr_i": (0x67, 0), "jalr": (0x67, 0)}
    if m in itype:
        op, f3 = itype[m]
        shamt = ops[2] & 0x3F
        if m in ("slli", "srli", "sraiw", "srliw", "slliw"):
            f7 = 0x10 if m == "srai" or m == "sraiw" else 0
            # RV64: shamt[5] goes to bit 30; srai/sraiw set funct6=010000
            imm = shamt | (0x400 if (m in ("srai", "sraiw")) else 0) | ((shamt & 0x20) << 20 >> 25 << 25 if False else ((shamt & 0x20) << 25))
            return i_type(op, r(ops[0]), f3, r(ops[1]), (shamt & 0x1F) | (0x20 if (shamt & 0x20) else 0) | (0x400 if m in ("srai", "sraiw") else 0))
        return i_type(op, r(ops[0]), f3, r(ops[1]), ops[2])
    rtype = {"add": (0, 0), "sub": (0, 0x20), "sll": (1, 0), "slt": (2, 0), "sltu": (3, 0),
             "xor": (4, 0), "srl": (5, 0), "sra": (5, 0x20), "or": (6, 0), "and": (7, 0),
             "addw": (0, 0x20 - 0x20), "subw": (0, 0x20), "sllw": (1, 0), "srlw": (5, 0),
             "sraw": (5, 0x20)}
    if m in rtype:
        f3, hi = rtype[m]
        op = 0x3B if m in ("addw", "subw", "sllw", "srlw", "sraw") else 0x33
        f7 = hi if m != "addw" else 0
        return r_type(op, r(ops[0]), f3, r(ops[1]), r(ops[2]), f7)
    raise ValueError(f"unknown mnemonic {mn}")

def write_elf(path, segments, entry):
    """segments: list of dicts {vaddr, data, flags(X=1,W=2,R=4), memsz(optional bss)}"""
    ehsize, phentsize, phnum = 64, 56, len(segments)
    off = ehsize + phentsize * phnum
    phdrs, blob = b"", b""
    for s in segments:
        data = s["data"]
        memsz = max(len(data), s.get("memsz", 0))
        phdrs += struct.pack("<IIQQQQQQ", 1, s["flags"], off, s["vaddr"], s["vaddr"],
                             len(data), memsz, s.get("align", 0x1000))
        blob += data
        off += len(data)
    eh = struct.pack("<4sBBBBBBBBBBBBHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                     2, 243, 1, entry, ehsize, 0, 0, ehsize, phentsize, phnum, 0, 0, 0)
    open(path, "wb").write(eh + phdrs + blob)
