#!/usr/bin/env python3
"""refint.py — independent RV64I guest reference interpreter.

CLEAN-ROOM SOURCE: written from the "Guest execution ABI" paragraph and the
ECALL table of inputs/commission.md ALONE. It is NOT derived from the
repository's rvrun, from crates/mvm's interpreter, or from the prover's
instruction expansion. It exists to be a third opinion in semantics
differentials: refint vs rvrun vs (preprocess+prove+verify public output).

Usage:
  refint.py <guest.elf> [seed-hex-64] [--cycles N] [--json]

Prints the public output as lowercase hex on stdout (empty line if none)
and "status=<halt|fault:WHY|budget> cycles=<n>" on stderr. With --json,
prints one JSON object {"status", "cycles", "output_hex"} on stdout.

Documented INTERPRETATION choices where the ABI text is terse (each is a
differential surface — if rvrun or the prover disagrees, that is a finding
to reconcile against the ABI text, not silently to copy):
  I1. Data memory is the unified byte-addressed space [0, 2^32). Its initial
      image contains the file contents of every PT_LOAD segment (executable
      ones included) plus zero-filled BSS (memsz beyond filesz); untouched
      addresses read zero. PF_X ranges are additionally IMMUTABLE: any store
      whose bytes intersect a PF_X range faults. Loads from PF_X ranges are
      fine and read the initial image.
  I2. An access (load or store) whose bytes reach or cross 2^32 faults.
  I3. Instruction fetch must be 4-byte aligned and lie inside a PF_X
      segment's [vaddr, vaddr+memsz); otherwise it faults.
  I4. ECALL with a7 outside {1,2,3,93} faults ("exactly these effects").
  I5. ECALL a7=3 requires 1 <= a1 <= 8 as an unsigned 64-bit register value
      and a total output <= 1 MiB; violations fault.
  I6. ECALL a7=2 reads the raw u64 a0 as the byte offset; any offset >= 32
      yields zero (right zero-padding below 32).
  I7. Loads/stores must be naturally aligned; misalignment faults.
  I8. JALR clears bit 0 of the computed target.
  I9. FENCE is a no-op whatever its predecessor/successor bits.
  I10. Registers are 64-bit; writes to x0 are discarded; all start at zero
      except sp (x2) = 0xfffff000; pc starts at e_entry.
  I11. Every retired instruction costs one cycle, ECALL included; the halt
      must retire within the cycle budget.
"""

import json
import struct
import sys

MASK64 = (1 << 64) - 1
PAGE = 4096
PT_LOAD = 1
PF_X = 1
PF_W = 2
PF_R = 4
MI_B = 1 << 20


class Fault(Exception):
    def __init__(self, why):
        self.why = why


def sext(v, bits):
    v &= (1 << bits) - 1
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def s64(v):
    return sext(v, 64)


class RefVM:
    def __init__(self, segments, entry, seed):
        """segments: list of (vaddr, flags, file_bytes, memsz)."""
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        self.pages = {}
        self.xranges = []
        for vaddr, flags, data, memsz in segments:
            for i, b in enumerate(data):
                self.wbyte(vaddr + i, b)
            if flags & PF_X:
                self.xranges.append((vaddr, vaddr + memsz))
        self.regs = [0] * 32
        self.regs[2] = 0xFFFFF000
        self.pc = entry
        self.seed = seed
        self.out = bytearray()
        self.retired = 0

    # ---- sparse byte memory over [0, 2^32) ----
    def wbyte(self, a, b):
        p = self.pages.get(a >> 12)
        if p is None:
            p = bytearray(PAGE)
            self.pages[a >> 12] = p
        p[a & 0xFFF] = b

    def rbyte(self, a):
        p = self.pages.get(a >> 12)
        return p[a & 0xFFF] if p is not None else 0

    def read(self, addr, n):
        return bytes(self.rbyte(addr + i) for i in range(n))

    def write(self, addr, val, n):
        for i in range(n):
            self.wbyte(addr + i, (val >> (8 * i)) & 0xFF)

    def in_x(self, a):
        return any(lo <= a < hi for lo, hi in self.xranges)

    # ---- helpers ----
    def wr(self, rd, val):
        if rd != 0:
            self.regs[rd] = val & MASK64

    def memaddr(self, base, imm, size, kind):
        addr = (base + imm) & MASK64
        if addr % size != 0:
            raise Fault("%s-misaligned" % kind)
        if addr + size > (1 << 32):
            raise Fault("%s-out-of-range" % kind)
        return addr

    def fetch(self, pc):
        if pc % 4 != 0:
            raise Fault("fetch-misaligned")
        if pc + 4 > (1 << 32):
            raise Fault("fetch-out-of-range")
        if not (self.in_x(pc) and self.in_x(pc + 3)):
            raise Fault("fetch-outside-imem")
        return struct.unpack("<I", self.read(pc, 4))[0]

    def ecall(self):
        a7 = self.regs[17]
        a0 = self.regs[10]
        a1 = self.regs[11]
        if a7 == 1:
            self.regs[10] = 32
        elif a7 == 2:
            off = a0  # raw u64
            if off >= 32:
                v = 0
            else:
                chunk = self.seed[off:off + 8]
                chunk = chunk + b"\x00" * (8 - len(chunk))
                v = int.from_bytes(chunk, "little")
            self.regs[10] = v
        elif a7 == 3:
            n = a1  # raw u64
            if not (1 <= n <= 8):
                raise Fault("ecall3-length")
            if len(self.out) + n > MI_B:
                raise Fault("ecall3-overflow")
            self.out += (a0 & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        elif a7 == 93:
            if a0 == 0:
                return "halt"
            raise Fault("halt-invalid")
        else:
            raise Fault("ecall-unknown")
        return None

    def step(self):
        pc = self.pc
        word = self.fetch(pc)
        op = word & 0x7F
        rd = (word >> 7) & 31
        f3 = (word >> 12) & 7
        rs1 = (word >> 15) & 31
        rs2 = (word >> 20) & 31
        f7 = (word >> 25) & 0x7F
        a = self.regs[rs1]
        b = self.regs[rs2]
        npc = pc + 4
        val = None

        if op == 0x37:  # LUI
            imm = sext(word & 0xFFFFF000, 32)  # imm[31:12] then sext32
            val = imm & MASK64
        elif op == 0x17:  # AUIPC
            imm = sext(word & 0xFFFFF000, 32) & MASK64
            val = (pc + imm) & MASK64
        elif op == 0x6F:  # JAL
            imm = ((word >> 31) & 1) << 20 | ((word >> 12) & 0xFF) << 12 | \
                  ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3FF) << 1
            imm = sext(imm, 21)
            self.wr(rd, (pc + 4) & MASK64)
            npc = (pc + imm) & MASK64
        elif op == 0x67 and f3 == 0:  # JALR
            imm = sext(word >> 20, 12)
            t = (pc + 4) & MASK64
            npc = (a + imm) & MASK64 & ~1  # I8: clear bit 0
            self.wr(rd, t)
        elif op == 0x63:  # branches
            imm = ((word >> 31) & 1) << 12 | ((word >> 7) & 1) << 11 | \
                  ((word >> 25) & 0x3F) << 5 | ((word >> 8) & 0xF) << 1
            imm = sext(imm, 13)
            if f3 == 0:
                taken = a == b
            elif f3 == 1:
                taken = a != b
            elif f3 == 4:
                taken = s64(a) < s64(b)
            elif f3 == 5:
                taken = s64(a) >= s64(b)
            elif f3 == 6:
                taken = a < b
            elif f3 == 7:
                taken = a >= b
            else:
                raise Fault("illegal-branch-funct3")
            if taken:
                npc = (pc + imm) & MASK64
        elif op == 0x03:  # loads
            imm = sext(word >> 20, 12)
            if f3 == 0:
                size, ext = 1, 8
            elif f3 == 1:
                size, ext = 2, 16
            elif f3 == 2:
                size, ext = 4, 32
            elif f3 == 3:
                size, ext = 8, 64
            elif f3 == 4:
                size, ext = 1, 0
            elif f3 == 5:
                size, ext = 2, 0
            elif f3 == 6:
                size, ext = 4, 0
            else:
                raise Fault("illegal-load-funct3")
            addr = self.memaddr(a, imm, size, "load")
            v = int.from_bytes(self.read(addr, size), "little")
            val = sext(v, ext) & MASK64 if ext else v
        elif op == 0x23:  # stores
            imm = sext(((word >> 25) << 5) | ((word >> 7) & 31), 12)
            size = 1 << f3 if f3 <= 3 else None
            if size is None:
                raise Fault("illegal-store-funct3")
            addr = self.memaddr(a, imm, size, "store")
            if any(self.in_x(addr + i) for i in range(size)):
                raise Fault("store-to-imem")
            self.write(addr, b, size)
        elif op == 0x13:  # OP-IMM
            imm = sext(word >> 20, 12)
            if f3 == 0:
                val = (a + imm) & MASK64
            elif f3 == 2:
                val = 1 if s64(a) < imm else 0
            elif f3 == 3:
                val = 1 if a < (imm & MASK64) else 0
            elif f3 == 4:
                val = a ^ (imm & MASK64)
            elif f3 == 6:
                val = a | (imm & MASK64)
            elif f3 == 7:
                val = a & (imm & MASK64)
            elif f3 == 1:  # SLLI
                if (word >> 26) & 0x3F:
                    raise Fault("illegal-slli")
                val = (a << ((word >> 20) & 0x3F)) & MASK64
            elif f3 == 5:  # SRLI / SRAI
                sh = (word >> 20) & 0x3F
                top = (word >> 26) & 0x3F
                if top == 0:
                    val = a >> sh
                elif top == 0x10:
                    val = (s64(a) >> sh) & MASK64
                else:
                    raise Fault("illegal-srxi")
            else:
                raise Fault("illegal-op-imm")
        elif op == 0x33:  # OP
            if f3 == 0 and f7 == 0x00:
                val = (a + b) & MASK64
            elif f3 == 0 and f7 == 0x20:
                val = (a - b) & MASK64
            elif f3 == 1 and f7 == 0x00:
                val = (a << (b & 63)) & MASK64
            elif f3 == 2 and f7 == 0x00:
                val = 1 if s64(a) < s64(b) else 0
            elif f3 == 3 and f7 == 0x00:
                val = 1 if a < b else 0
            elif f3 == 4 and f7 == 0x00:
                val = a ^ b
            elif f3 == 5 and f7 == 0x00:
                val = a >> (b & 63)
            elif f3 == 5 and f7 == 0x20:
                val = (s64(a) >> (b & 63)) & MASK64
            elif f3 == 6 and f7 == 0x00:
                val = a | b
            elif f3 == 7 and f7 == 0x00:
                val = a & b
            else:
                raise Fault("illegal-op")
        elif op == 0x1B:  # OP-IMM-32
            imm = sext(word >> 20, 12)
            if f3 == 0:  # ADDIW
                val = sext((a + imm) & 0xFFFFFFFF, 32) & MASK64
            elif f3 == 1:  # SLLIW
                if (word >> 25) & 0x7F:
                    raise Fault("illegal-slliw")
                val = sext((a << ((word >> 20) & 31)) & 0xFFFFFFFF, 32) & MASK64
            elif f3 == 5:  # SRLIW / SRAIW
                sh = (word >> 20) & 31
                top = (word >> 25) & 0x7F
                if top == 0:
                    v32 = (a & 0xFFFFFFFF) >> sh
                elif top == 0x20:
                    v32 = (sext(a & 0xFFFFFFFF, 32) >> sh) & 0xFFFFFFFF
                else:
                    raise Fault("illegal-srxiw")
                val = sext(v32, 32) & MASK64
            else:
                raise Fault("illegal-op-imm-32")
        elif op == 0x3B:  # OP-32
            if f3 == 0 and f7 == 0x00:
                v32 = (a + b) & 0xFFFFFFFF
            elif f3 == 0 and f7 == 0x20:
                v32 = (a - b) & 0xFFFFFFFF
            elif f3 == 1 and f7 == 0x00:
                v32 = (a << (b & 31)) & 0xFFFFFFFF
            elif f3 == 5 and f7 == 0x00:
                v32 = (a & 0xFFFFFFFF) >> (b & 31)
            elif f3 == 5 and f7 == 0x20:
                v32 = (sext(a & 0xFFFFFFFF, 32) >> (b & 31)) & 0xFFFFFFFF
            else:
                raise Fault("illegal-op-32")
            val = sext(v32, 32) & MASK64
        elif op == 0x0F and f3 == 0:  # FENCE — no-op (I9)
            pass
        elif op == 0x73:  # SYSTEM
            if word == 0x00000073:
                r = self.ecall()
                if r == "halt":
                    self.pc = npc
                    return "halt"
            elif word == 0x00100073:
                raise Fault("ebreak")
            else:
                raise Fault("privileged")
        else:
            raise Fault("illegal-opcode")

        if val is not None:
            self.wr(rd, val)
        self.pc = npc
        return None

    def run(self, max_cycles):
        while True:
            if self.retired >= max_cycles:
                return ("budget", self.retired)
            try:
                r = self.step()
            except Fault as e:
                return ("fault:" + e.why, self.retired)
            self.retired += 1
            if r == "halt":
                return ("halt", self.retired)


# ---- ELF64 loader (from the ABI text: ET_EXEC, e_machine=243, e_flags=0,
# ---- 56-byte phdrs, nonoverlapping PT_LOAD below 2^32, <= 64 MiB each) ----
def load_elf(blob):
    if len(blob) < 64:
        raise Fault("elf-too-short")
    if blob[:4] != b"\x7fELF":
        raise Fault("elf-bad-magic")
    if blob[4] != 2:
        raise Fault("elf-not-64")
    if blob[5] != 1:
        raise Fault("elf-not-little-endian")
    if blob[6] != 1:
        raise Fault("elf-bad-ident-version")
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum) = struct.unpack_from("<HHIQQQIHHH", blob, 16)
    if e_type != 2:
        raise Fault("elf-not-et-exec")
    if e_machine != 243:
        raise Fault("elf-bad-machine")
    if e_version != 1:
        raise Fault("elf-bad-version")
    if e_flags != 0:
        raise Fault("elf-flags-not-zero")
    if e_phentsize != 56:
        raise Fault("elf-bad-phentsize")
    if e_entry >= (1 << 32):
        raise Fault("elf-entry-too-high")
    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz,
         _p_align) = struct.unpack_from("<IIQQQQQQ", blob, off)
        if p_type == 0:
            continue
        if p_type != PT_LOAD:
            raise Fault("elf-phdr-not-load")
        if p_filesz > p_memsz:
            raise Fault("elf-filesz-gt-memsz")
        if p_memsz > (64 << 20):
            raise Fault("elf-segment-too-big")
        if p_vaddr + p_memsz > (1 << 32):
            raise Fault("elf-segment-too-high")
        if p_offset + p_filesz > len(blob):
            raise Fault("elf-segment-past-eof")
        data = blob[p_offset:p_offset + p_filesz]
        segments.append((p_vaddr, p_flags, data, p_memsz))
    for i in range(len(segments)):
        for j in range(i + 1, len(segments)):
            (a0, _, _, am) = segments[i]
            (b0, _, _, bm) = segments[j]
            if a0 < b0 + bm and b0 < a0 + am:
                raise Fault("elf-segments-overlap")
    return segments, e_entry


def run_file(path, seed, max_cycles):
    with open(path, "rb") as f:
        blob = f.read()
    segments, entry = load_elf(blob)
    vm = RefVM(segments, entry, seed)
    return vm.run(max_cycles) + (bytes(vm.out),)


def main():
    args = sys.argv[1:]
    if not args:
        print("usage: refint.py <guest.elf> [seed-hex-64] [--cycles N] [--json]",
              file=sys.stderr)
        return 2
    path = args[0]
    seed = bytes(32)
    max_cycles = 20_000_000
    as_json = False
    i = 1
    while i < len(args):
        if args[i] == "--cycles":
            i += 1
            max_cycles = int(args[i], 0)
        elif args[i] == "--json":
            as_json = True
        else:
            seed = bytes.fromhex(args[i].removeprefix("0x"))
        i += 1
    status, cycles, out = run_file(path, seed, max_cycles)
    if as_json:
        print(json.dumps({"status": status, "cycles": cycles,
                          "output_hex": out.hex()}))
    else:
        print(out.hex())
        print("status=%s cycles=%d" % (status, cycles), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
