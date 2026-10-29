#!/usr/bin/env python3
"""refint-rv64i.py — [crash-hunt s27] an INDEPENDENT RV64I reference
interpreter for the commission's Guest execution ABI (ELF64 ET_EXEC,
e_machine=243, PT_LOAD below 2^32, byte-addressed flat data memory,
naturally aligned loads/stores, 4-byte fetch, sp=0xfffff000, ECALL
1/2/3/93, FENCE a no-op, EBREAK a fault). Pure Python; exists to
cross-check gen-fuzz-rv64i's tracked model WITHOUT the prover, so an
encoding or bookkeeping bug is caught before any gate run.

usage: refint-rv64i.py ELF [INPUT-HEX [MAX-RETIRED]]
prints: <status> <retired> <output-hex>
  status: halted | fault:<name> | limit
"""
import struct, sys

M64 = (1 << 64) - 1

def sx(v, b):
    v &= (1 << b) - 1
    return v - (1 << b) if v >> (b - 1) else v

def u64(v):
    return v & M64

def load_elf(path):
    b = open(path, "rb").read()
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "not ELF64 LE"
    (e_type, e_machine, _v, e_entry, e_phoff, _sh, _fe, e_eh, e_phentsize,
     e_phnum) = struct.unpack_from("<HHIQQQIHHH", b, 16)
    assert e_type == 2 and e_machine == 243, "not ET_EXEC machine 243"
    imem, dmem = {}, {}
    xranges = []
    for i in range(e_phnum):
        (p_type, p_flags, p_off, p_vaddr, _paddr, p_filesz, p_memsz,
         _al) = struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize)
        if p_type != 1:
            continue
        assert p_vaddr + p_memsz <= 1 << 32, "segment above 2^32"
        for j in range(p_filesz):
            byte = b[p_off + j]
            if p_flags & 1:
                imem[p_vaddr + j] = byte
            else:
                dmem[p_vaddr + j] = byte
        if p_flags & 1:
            xranges.append((p_vaddr, p_vaddr + p_memsz))
    return e_entry, imem, dmem, xranges

def fetch_word(imem, pc):
    w = 0
    for i in range(4):
        a = pc + i
        w |= imem.get(a, 0) << (8 * i)
    return w

def run(path, input32, max_ret):
    pc, imem, dmem, xranges = load_elf(path)
    x = [0] * 32
    x[2] = 0xFFFFF000
    out = bytearray()
    ret = 0
    def in_x(a):
        return any(lo <= a < hi for lo, hi in xranges)
    while ret < max_ret:
        if pc % 4:
            return f"fault:fetch-misaligned:{pc:#x}", ret, out.hex()
        # fetch only from the PF_X union (a word must lie inside one range)
        if not any(lo <= pc and pc + 4 <= hi for lo, hi in xranges):
            return f"fault:fetch-outside:{pc:#x}", ret, out.hex()
        iw = fetch_word(imem, pc)
        op = iw & 0x7F
        rd = (iw >> 7) & 31
        f3 = (iw >> 12) & 7
        rs1 = (iw >> 15) & 31
        rs2 = (iw >> 20) & 31
        f7 = iw >> 25
        pc4 = pc + 4
        npc = pc4
        if op == 0x37:                       # LUI (sign-extends bit 31)
            v = u64(sx(iw & 0xFFFFF000, 32))
        elif op == 0x17:                     # AUIPC (+ sign-extended imm)
            v = u64(pc + sx(iw & 0xFFFFF000, 32))
        elif op == 0x6F:                     # JAL
            imm = sx((((iw >> 31) & 1) << 20) | (((iw >> 12) & 0xFF) << 12)
                     | (((iw >> 20) & 1) << 11) | (((iw >> 21) & 0x3FF) << 1), 21)
            v = u64(pc4)
            npc = u64(pc + imm)
        elif op == 0x67 and f3 == 0:         # JALR
            imm = sx(iw >> 20, 12)
            t = u64(x[rs1] + imm) & ~1
            v = u64(pc4)
            npc = t
        elif op == 0x63:                     # BRANCH
            a, b = x[rs1], x[rs2]
            take = {0: a == b, 1: a != b, 4: sx(a, 64) < sx(b, 64),
                    5: sx(a, 64) >= sx(b, 64), 6: a < b, 7: a >= b}.get(f3)
            if take is None:
                return f"fault:decode:{iw:#x}", ret, out.hex()
            if take:
                imm = sx((((iw >> 31) & 1) << 12) | (((iw >> 7) & 1) << 11)
                         | (((iw >> 25) & 0x3F) << 5) | (((iw >> 8) & 0xF) << 1), 13)
                npc = u64(pc + imm)
            v = None
        elif op == 0x03:                     # LOAD
            imm = sx(iw >> 20, 12)
            ea = u64(x[rs1] + imm)
            w = {0: 1, 1: 2, 2: 4, 3: 8, 4: 1, 5: 2, 6: 4}.get(f3)
            if w is None or ea % w:
                return f"fault:load:{ea:#x}/{f3}", ret, out.hex()
            raw = 0
            for i in range(w):
                raw |= dmem.get((ea + i) & M64, 0) << (8 * i)
            v = {0: u64(sx(raw, 8)), 1: u64(sx(raw, 16)), 2: u64(sx(raw, 32)),
                 3: raw, 4: raw, 5: raw, 6: raw}[f3]
        elif op == 0x23:                     # STORE
            imm = sx((((iw >> 25) & 0x7F) << 5) | ((iw >> 7) & 0x1F), 12)
            ea = u64(x[rs1] + imm)
            w = {0: 1, 1: 2, 2: 4, 3: 8}.get(f3)
            if w is None or ea % w:
                return f"fault:store:{ea:#x}/{f3}", ret, out.hex()
            if in_x_range(ea, w, xranges):
                return f"fault:store-imem:{ea:#x}", ret, out.hex()
            for i in range(w):
                dmem[(ea + i) & M64] = (x[rs2] >> (8 * i)) & 0xFF
            v = None
        elif op == 0x13:                     # OP-IMM
            imm = sx(iw >> 20, 12)
            a = x[rs1]
            if f3 == 0:
                v = u64(a + imm)
            elif f3 == 2:
                v = 1 if sx(a, 64) < imm else 0
            elif f3 == 3:
                v = 1 if a < u64(imm) else 0
            elif f3 == 4:
                v = a ^ u64(imm)
            elif f3 == 6:
                v = a | u64(imm)
            elif f3 == 7:
                v = a & u64(imm)
            elif f3 == 1:                    # SLLI
                sh = (iw >> 20) & 0x3F
                v = u64(a << sh)
            elif f3 == 5:
                sh = (iw >> 20) & 0x3F
                v = u64(sx(a, 64) >> sh) if f7 == 0x20 else a >> sh
            else:
                return f"fault:decode:{iw:#x}", ret, out.hex()
        elif op == 0x33:                     # OP
            a, b = x[rs1], x[rs2]
            sh6 = b & 0x3F
            if f3 == 0:
                v = u64(a - b) if f7 == 0x20 else u64(a + b)
            elif f3 == 1:
                v = u64(a << sh6)
            elif f3 == 2:
                v = 1 if sx(a, 64) < sx(b, 64) else 0
            elif f3 == 3:
                v = 1 if a < b else 0
            elif f3 == 4:
                v = a ^ b
            elif f3 == 5:
                v = u64(sx(a, 64) >> sh6) if f7 == 0x20 else a >> sh6
            elif f3 == 6:
                v = a | b
            else:
                v = a & b
        elif op == 0x1B:                     # OP-IMM-32
            a, imm = x[rs1], (iw >> 20) & 0x3F
            if f3 == 0:
                v = u64(sx(u64(a + sx(iw >> 20, 12)) & 0xFFFFFFFF, 32))
            elif f3 == 1:
                v = u64(sx(u64(a << imm) & 0xFFFFFFFF, 32))
            elif f3 == 5:
                v = (u64(sx((a & 0xFFFFFFFF) >> imm, 32)) if f7 == 0x20
                     else u64(sx((a & 0xFFFFFFFF) >> imm, 32)))
            else:
                return f"fault:decode:{iw:#x}", ret, out.hex()
        elif op == 0x3B:                     # OP-32
            a, b = x[rs1], x[rs2]
            sh5 = b & 0x1F
            if f3 == 0:
                v = u64(sx(u64(a - b if f7 == 0x20 else a + b) & 0xFFFFFFFF, 32))
            elif f3 == 1:
                v = u64(sx(u64(a << sh5) & 0xFFFFFFFF, 32))
            elif f3 == 5:
                v = (u64(sx(sx(a & 0xFFFFFFFF, 32) >> sh5, 32)) if f7 == 0x20
                     else u64(sx((a & 0xFFFFFFFF) >> sh5, 32)))  # sraw / srlw
            else:
                return f"fault:decode:{iw:#x}", ret, out.hex()
        elif op == 0x0F:                     # FENCE
            v = None
        elif op == 0x73:                     # SYSTEM
            if iw == 0x00000073:             # ECALL
                a7, a0, a1 = x[17], x[10], x[11]
                if a7 == 1:
                    v = None
                    x[10] = 32   # ECALL-1/2 write the result into a0 (a
                elif a7 == 2:    # software-convention register, NOT rd —
                    off = a0     # rd of the ECALL word is x0; the value
                    n = 0 if off >= 32 else min(8, 32 - off)
                    v = 0        # must land in x10 — the caught refint
                    for i in range(n):
                        v |= input32[off + i] << (8 * i)
                    x[10] = v    # bug behind the whole genbug class)
                elif a7 == 3:
                    if not 1 <= a1 <= 8:
                        return f"fault:ecall-badlen:{a1}", ret, out.hex()
                    if len(out) + a1 > 1 << 20:
                        return "fault:output-overflow", ret, out.hex()
                    for i in range(a1):
                        out.append((a0 >> (8 * i)) & 0xFF)
                    v = None
                elif a7 == 93:
                    if a0 != 0:
                        return f"fault:exit-nonzero:{a0}", ret, out.hex()
                    ret += 1
                    return "halted", ret, out.hex()
                else:
                    return f"fault:ecall-a7:{a7}", ret, out.hex()
            else:
                return f"fault:decode:{iw:#x}", ret, out.hex()
        else:
            return f"fault:decode:{iw:#x}@{pc:#x}", ret, out.hex()
        if v is not None:
            x[rd] = 0 if rd == 0 else v
        pc = npc
        ret += 1
    return "limit", ret, out.hex()

def in_x_range(addr, w, xranges):
    return any(lo <= a < hi for a in (addr, addr + w - 1) for lo, hi in xranges)

if __name__ == "__main__":
    elf = sys.argv[1]
    inp = bytes.fromhex(sys.argv[2]) if len(sys.argv) > 2 else bytes(32)
    inp = (inp + bytes(32))[:32]
    mr = int(sys.argv[3]) if len(sys.argv) > 3 else 100000
    st, ret, out = run(elf, inp, mr)
    print(st, ret, out)
