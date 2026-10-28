#!/usr/bin/env python3
"""window-overlap-guests.py — [rc19 G12] the window-overlap class's four
guests, COMMITTED (the class that crashed the check's hidden draw at
rc17/rc18: a guest whose PT_LOAD data lands inside the retired output
window [2^29, 2^29+1MiB) — the stage-2 engine faulted the STORE with
StoreToOutput; the ABI has NO reserved region, so the store is LEGAL and
must prove).

Each guest: one RX segment at 0x1000 + one RW PT_LOAD at the guest's
vaddr; the program stores a word there, loads it back, and emits a
CROSSING output stream (3 bytes then 8 bytes — the second emission
crosses the word boundary at a=3, exercising the shadow's in-word AND
overflow contribution paths), then exits 0.

Model outputs are fixed by construction (the emit values are constants).
"""
import struct, sys, os

def emit_len_prog(vaddr, v1, v2):
    """store 0x5a at vaddr; load; emit(v1,3); emit(v2,8); exit."""
    def lui(rd, imm20): return ((imm20 & 0xfffff) << 12) | (rd << 7) | 0x37
    def addi(rd, rs1, imm): return (((imm & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13)
    def sw(rs2, rs1, imm): return (((imm & 0x1f) << 7) | (rs2 << 20) | (rs1 << 15) | (0b010 << 12) | 0x23)
    def lw(rd, rs1, imm): return (((imm & 0xfff) << 20) | (rs1 << 15) | (0b010 << 12) | (rd << 7) | 0x03)
    def ecall(): return 0x00000073
    assert 0 <= (vaddr & 0xfff) < 0x800, "keep low 12 bits small for addi"
    code = [
        lui(10, vaddr >> 12),        # a0 = vaddr
        addi(10, 10, vaddr & 0xfff),
        addi(11, 0, 0x5a),           # the stored word
        sw(11, 10, 0),               # sw a1, 0(a0)   <- the class's store
        lw(12, 10, 0),               # lw a2, 0(a0)   <- read it back
        addi(13, 0, 0x9d),           # a3 = sanity (unused)
        addi(10, 0, v1 & 0xfff),     # a0 = emission value 1
        addi(11, 0, 3),              # a1 = length 3
        addi(17, 0, 3),              # a7 = x17 = ECALL-3
        ecall(),                     # emit(v1, 3) at λ=0
        addi(10, 0, v2 & 0xfff),     # a0 = emission value 2
        addi(11, 0, 8),              # a1 = length 8
        ecall(),                     # emit(v2, 8) at λ=3 — CROSSING (a=3, a+n=11)
        addi(10, 0, 0),              # a0 = 0
        addi(17, 0, 93),             # a7 = x17 = ECALL-93
        ecall(),
    ]
    return b''.join(struct.pack('<I', w & 0xffffffff) for w in code)

def mkelf(path, vaddr, v1, v2):
    insns = emit_len_prog(vaddr, v1, v2)
    ident = b'\x7fELF\x02\x01\x01' + b'\x00' * 9
    eh = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 243, 1, 0x1000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    def ph(flags, off, vaddr, filesz, memsz):
        return struct.pack('<IIQQQQQQ', 1, flags, off, vaddr, vaddr, filesz, memsz, 0x1000)
    data = b'\x00' * 16
    off1 = 64 + 2 * 56
    off2 = off1 + len(insns)
    phs = ph(5, off1, 0x1000, len(insns), len(insns)) + ph(6, off2, vaddr, len(data), len(data))
    open(path, 'wb').write(eh + phs + insns + data)
    out = (v1 & 0xfff).to_bytes(8, 'little')[:3] + (v2 & 0xfff).to_bytes(8, 'little')
    return out.hex()

def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '/tmp/window-overlap'
    os.makedirs(outdir, exist_ok=True)
    guests = [
        ('win-high-seg', 0xF0000000),
        ('win-mid-seg', 0x20000100),
        ('win-in-window', 0x20000040),
        ('win-low-seg', 0x10000),
    ]
    rows = []
    for i, (name, vaddr) in enumerate(guests):
        v1 = 0x111 + 0x10 * i
        v2 = 0x20000 + 0x1000 * i
        out = mkelf(os.path.join(outdir, name + '.elf'), vaddr, v1, v2)
        rows.append((name, out))
    with open(os.path.join(outdir, 'expect.tsv'), 'w') as f:
        f.write("name\tkind\telf_bytes\tretired\tmodel_output\tnote\n")
        for name, out in rows:
            f.write(f"{name}\tprove\t{os.path.getsize(os.path.join(outdir, name + '.elf'))}\t0\t{out}\trc19-G12 window-overlap class (store inside/above the retired 2^29 window; crossing emissions)\n")
    print(f"wrote {len(rows)} guests to {outdir}")

if __name__ == '__main__':
    main()
