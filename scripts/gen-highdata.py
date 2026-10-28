#!/usr/bin/env python3
"""gen-highdata.py — [rc19 G13] the HIGH-DATA-COVERAGE generator class:
N deterministic draws of guests whose RW PT_LOAD lands at HIGH addresses
(spread across [2^29, 2^29+1MiB) — the retired output window — plus the
wider high space), each storing MULTIPLE words (incl. sub-word stores),
loading them back, and emitting a varied output stream (lengths 1..8 with
several CROSSINGS). The class that found the check's hidden crash: no
committed corpus had data above 2^29.

Model outputs are computed by construction (an emission of value v with
length n appends v's n low LE bytes; the store/load word feeds one
emission so a mis-compiled memory would show in the model).
"""
import struct, sys, os

def li32(rd, val):
    """lui+addi for a 32-bit value (val's low 12 bits signed-safe range)."""
    def lui(r, imm): return ((imm & 0xfffff) << 12) | (r << 7) | 0x37
    def addi(r, s, imm): return (((imm & 0xfff) << 20) | (s << 15) | (r << 7) | 0x13)
    lo = val & 0xfff
    hi = (val >> 12) & 0xfffff
    if lo >= 0x800:
        hi = (hi + 1) & 0xfffff
    return [lui(rd, hi), addi(rd, rd, lo)]

def sb(rs2, rs1, imm): return (((imm & 0x1f) << 7) | (rs2 << 20) | (rs1 << 15) | (0b000 << 12) | 0x23)
def sw(rs2, rs1, imm): return (((imm & 0x1f) << 7) | (rs2 << 20) | (rs1 << 15) | (0b010 << 12) | 0x23)
def lw(rd, rs1, imm): return (((imm & 0xfff) << 20) | (rs1 << 15) | (0b010 << 12) | (rd << 7) | 0x03)
def addi(rd, rs1, imm): return (((imm & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13)
def ecall(): return 0x00000073

def build(vaddr, seed):
    """Deterministic per-seed program. Returns (insns_bytes, model_output)."""
    vals = [0x5a, 0xa5, 0x1234, (seed * 2654435761) & 0xffff]
    code = []
    code += li32(10, vaddr)               # a0 = the RW base
    for i, v in enumerate(vals):
        code += li32(11, 0x1000 + v)      # a distinct word
        code.append(sw(11, 10, 8 * i))    # sw into the high segment
    code.append(sb(11, 10, 0))            # a sub-word store at lane 0
    code.append(lw(12, 10, 8))            # lw the second word back
    # emission stream: (value, length) pairs with crossings
    emits = [(vals[0], 3), (vals[1], 8), (vals[2], 5), (0x77, 1),
             (0x8899, 8), (0x5a5a5a, 7), (0x31337, 8), (0xc0ffee, 6),
             (0xdead, 8), (0xbeef, 2), (0xabcdef, 8), (0x1234567, 4)]
    model = b''
    for v, n in emits:
        code += li32(10, v)
        code.append(addi(11, 0, n))
        code.append(addi(17, 0, 3))
        code.append(ecall())
        model += v.to_bytes(8, 'little')[:n]
    code += li32(10, 0)
    code.append(addi(17, 0, 93))
    code.append(ecall())
    insns = b''.join(struct.pack('<I', w & 0xffffffff) for w in code)
    return insns, model.hex()

def mkelf(path, vaddr, seed):
    insns, model = build(vaddr, seed)
    ident = b'\x7fELF\x02\x01\x01' + b'\x00' * 9
    eh = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 243, 1, 0x1000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    def ph(flags, off, vaddr, filesz, memsz):
        return struct.pack('<IIQQQQQQ', 1, flags, off, vaddr, vaddr, filesz, memsz, 0x1000)
    data = b'\x00' * 64
    off1 = 64 + 2 * 56
    off2 = off1 + len(insns)
    phs = ph(5, off1, 0x1000, len(insns), len(insns)) + ph(6, off2, vaddr, len(data), len(data))
    open(path, 'wb').write(eh + phs + insns + data)
    return model

def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 24
    outdir = sys.argv[2] if len(sys.argv) > 2 else '/tmp/highdata'
    os.makedirs(outdir, exist_ok=True)
    rows = []
    for i in range(n):
        # spread: half inside the retired window, half across the high space
        if i % 2 == 0:
            vaddr = 0x20000000 + 0x800 * ((i * 37) % 2048) + (i % 8) * 8
        else:
            vaddr = 0x20000000 + 0x100000 * (1 + (i % 200)) + ((i * 4099) % 0x800)
        vaddr &= ~0x7
        name = f"hd-{i:03d}"
        model = mkelf(os.path.join(outdir, name + '.elf'), vaddr, i + 1)
        rows.append((name, os.path.getsize(os.path.join(outdir, name + '.elf')), model, vaddr))
    with open(os.path.join(outdir, 'expect.tsv'), 'w') as f:
        f.write("name\tkind\telf_bytes\tretired\tmodel_output\tnote\n")
        for name, sz, model, vaddr in rows:
            f.write(f"{name}\tprove\t{sz}\t0\t{model}\trc19-G13 high-data class vaddr=0x{vaddr:08x}\n")
    print(f"wrote {len(rows)} guests to {outdir}")

if __name__ == '__main__':
    main()
