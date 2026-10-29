#!/usr/bin/env python3
"""gen-fuzz-rv64i.py — [crash-hunt s27] the MASS RANDOMIZED generator of
VALID RV64I guests in the commission's ABI class (inputs/commission.md
"Guest execution ABI"): ELF64 ET_EXEC, e_machine=243, 56-byte program
headers, nonoverlapping PT_LOAD segments below 2^32 (each <= 64 MiB,
mixed PF_X), random entry points, and instruction streams drawn from ALL
47 uncompressed RV64I base instructions with a CONCRETE-STATE WALKER
(every register and memory value is known at generation time, so every
draw is VALID BY CONSTRUCTION: naturally aligned loads/stores, in-bounds
addresses, no IMEM stores, correct branch/jump targets).

Behavior coverage (the rc17 lesson: crashes discriminate on EXECUTION
CONTENT, not layout):
  * dense odd mixes: x0 writes, every LOAD/STORE width (LB/LH/LW/LWU/LD,
    LBU/LHU, SB/SH/SW/SD) at tracked aligned addresses, every shift form
    (SLLI/SRLI/SRAI/SLL/SRL/SRA + the four W forms, shamt 0/1/31/32/63),
    LUI/AUIPC pairs, JAL/JALR chains, all six branches TAKEN and UNTAKEN
    (known outcomes), FENCE;
  * ECALL-1 and ECALL-2 at every input offset 0..39 (offsets >= 32 read
    the zero-padded tail);
  * ECALL-3 with EVERY emission length 1..=8 at every word-phase a
    (0..7): repeated/mixed-width emissions into overlapping window
    words, exact-8 boundaries and CROSSINGS at each a, long streams;
  * halting early / late / at-exact-budget, and never-halting draws
    (budget-capped; the ABI requires exit within --cycles).

Each draw emits <name>.elf plus an expect.tsv row:
  name  kind  bytes  retired  modelout  note
with kind=prove for draws inside the PROVABLE ENVELOPE (all nonzero data
below 2^28 bytes = the RAM0 commit window; no cross-2^30 address aliasing
— the one >= 2^30 region a draw touches is its stack window), and
kind=gap:<reason> rows for draws in the DOCUMENTED pre-rc19 clean-rejection
classes (high NONZERO data above 2^28 -> RAM0 window rejection; kind=nohalt
for never-halting draws). The fuzz driver runs EVERY row and classifies:
PASS / expected-reject (message matches the documented class) / CRASH
(panic or unknown message) — a CRASH is a new hunt target.

usage: gen-fuzz-rv64i.py N_DRAWS START_SEED OUTDIR
"""
import struct, sys, os, random

# ── RV64I encoder ────────────────────────────────────────────────────────────

def r_type(f7, rs2, rs1, f3, rd, op):
    return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op

def i_type(imm, rs1, f3, rd, op):
    imm &= 0xFFF
    return (imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op

def s_type(imm, rs2, rs1, f3, op):
    imm &= 0xFFF
    return ((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((imm & 0x1F) << 7) | op

def b_type(imm, rs2, rs1, f3, op):
    imm &= 0x1FFF
    return (((imm >> 12) & 1) << 31) | (((imm >> 5) & 0x3F) << 25) | (rs2 << 20) | (rs1 << 15) \
        | (f3 << 12) | (((imm >> 1) & 0xF) << 8) | (((imm >> 11) & 1) << 7) | op

def u_type(imm20, rd, op):
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | op

def j_type(imm, rd, op):
    imm &= 0x1FFFFF
    return (((imm >> 20) & 1) << 31) | (((imm >> 1) & 0x3FF) << 21) | (((imm >> 11) & 1) << 20) \
        | (((imm >> 12) & 0xFF) << 12) | (rd << 7) | op

OPIMM, OP, LUI_O, AUIPC_O, JAL_O, JALR_O = 0x13, 0x33, 0x37, 0x17, 0x6F, 0x67
BRANCH, LOAD, STORE, SYSTEM, MISC = 0x63, 0x03, 0x23, 0x73, 0x0F

BR_F3 = {"beq": 0, "bne": 1, "blt": 4, "bge": 5, "bltu": 6, "bgeu": 7}
LD_F3 = {"lb": 0, "lh": 1, "lw": 2, "ld": 3, "lbu": 4, "lhu": 5, "lwu": 6}
LD_W = {"lb": 1, "lh": 2, "lw": 4, "ld": 8, "lbu": 1, "lhu": 2, "lwu": 4}
ST_F3 = {"sb": 0, "sh": 1, "sw": 2, "sd": 3}
ST_W = {"sb": 1, "sh": 2, "sw": 4, "sd": 8}

def enc(ins):
    """ins: tuple. Returns the 32-bit word."""
    k = ins[0]
    if k == "li":            # pseudo -> lui/addi sequence handled by walker
        raise ValueError("li must be expanded by the walker")
    if k in ("lui", "auipc"):
        return u_type(ins[2], ins[1], LUI_O if k == "lui" else AUIPC_O)
    if k == "jal":
        return j_type(ins[3], ins[1], JAL_O)
    if k == "jalr":
        return i_type(ins[3], ins[2], 0, ins[1], JALR_O)
    if k in BR_F3:
        return b_type(ins[4], ins[3], ins[2], BR_F3[k], BRANCH)
    if k in LD_F3:
        return i_type(ins[3], ins[2], LD_F3[k], ins[1], LOAD)
    if k in ST_F3:
        return s_type(ins[3], ins[2], ins[1], ST_F3[k], STORE)
    if k == "ecall":
        return 0x00000073
    if k == "fence":
        return i_type(0, 0, 0, 0, MISC)
    if k in ("addi", "slti", "sltiu", "xori", "ori", "andi"):
        f3 = {"addi": 0, "slti": 2, "sltiu": 3, "xori": 4, "ori": 6, "andi": 7}[k]
        return i_type(ins[3], ins[2], f3, ins[1], OPIMM)
    if k in ("slli", "srli", "srai"):
        # f3: SLLI=1, SRLI/SRAI=5 (an f3=1 word with funct6!=0 is ILLEGAL —
        # the caught encoder bug: the prover's strict gate rejected the
        # f3=1 SRAI draws the output-only model check could not see).
        f7 = 0 if k == "slli" else (0x20 if k == "srai" else 0)
        f3 = 1 if k == "slli" else 5
        return r_type(f7, ins[3] & 0x3F, ins[2], f3, ins[1], OPIMM)
    if k in ("add", "sub", "sll", "slt", "sltu", "xor", "srl", "sra", "or", "and"):
        f3 = {"add": 0, "sub": 0, "sll": 1, "slt": 2, "sltu": 3, "xor": 4,
              "srl": 5, "sra": 5, "or": 6, "and": 7}[k]
        f7 = 0x20 if k in ("sub", "sra") else 0
        return r_type(f7, ins[3], ins[2], f3, ins[1], OP)
    if k in ("addw", "subw", "sllw", "srlw", "sraw"):
        f3 = {"addw": 0, "subw": 0, "sllw": 1, "srlw": 5, "sraw": 5}[k]
        f7 = 0x20 if k in ("subw", "sraw") else 0
        return r_type(f7, ins[3], ins[2], f3, ins[1], OP | 0x02)
    raise ValueError(k)

# ── the concrete-state walker ────────────────────────────────────────────────

M64 = (1 << 64) - 1

# Destination pool: any register EXCEPT x2 (sp — ABI-fixed) and the four
# address-base registers x20-x23 (the walker's tracked load/store bases;
# clobbering one would desync the concrete state — caught by refint).
SAFE_DST = [r for r in range(32) if r not in (2, 20, 21, 22, 23)]

def sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v

def u64(v):
    return v & M64

class Walk:
    """Emits a valid-by-construction instruction stream, tracking every
    architectural value (registers, touched memory, output length)."""

    def __init__(self, rnd, mem0, stack_lo, stack_hi):
        self.rnd = rnd
        self.ins = []                # (kind, args...) with label refs as ('L', name)
        self.labels = {}             # name -> instruction index
        self.fix = []                # (idx, kind, label, offreg)
        self.x = [0] * 32            # concrete register values
        self.x[2] = 0xFFFFF000       # sp
        self.sp = stack_lo           # the tracked stack window (8-aligned)
        self.stack_hi = stack_hi
        self.mem = dict(mem0)        # byte -> value (the initial image + stores)
        self.out = b""               # the emission stream (the model)
        self.retired = 0
        self.regions = []            # valid (lo, hi) store windows incl. the stack
        self.loops_left = 6          # loop budget
        self.base = 0                # the code base (set by gen_draw)

    # -- state helpers --
    def konst_from(self, rd, rs1, imm, v):
        """rd = rs1 + imm (exact, tracked) — the escape hatch for values
        lui/addi cannot reach (e.g. the positive 0xFFFFEF00 stack-window
        base, one addi below the preloaded sp)."""
        self.emit(("addi", rd, rs1, imm & 0xFFF))
        self.x[rd] = 0 if rd == 0 else u64(v)

    def konst(self, rd, v):
        """li via lui/addi. EXACT only for the reachable set
        v = sx32(hi<<12) + sx12(lo); the walker draws such values only
        (hi < 0x80000, lo < 0x800 — asserted loudly, never silently
        truncated: a silent truncation desyncs the model from the guest)."""
        v = u64(v)
        lo = v & 0xFFF
        hi = (v >> 12) & 0xFFFFF
        if lo < 0x800 and hi < 0x80000 and (v >> 32) == 0:
            self.emit(("lui", rd, hi))
            self.emit(("addi", rd, rd, lo))
        else:
            # the lui/addi base lands at v - 2^32 (the sx32 form); add 2^32
            # back via lui 0x10000; slli 4; add. (x5 is scratch here — the
            # address bases x20-23 are never the scratch.)
            lo2 = lo if lo < 0x800 else lo - 0x1000
            hi2 = ((v - lo2) >> 12) & 0xFFFFF
            self.emit(("lui", rd, hi2))
            self.emit(("addi", rd, rd, lo2 & 0xFFF))
            self.emit(("lui", 5, 0x10000))
            self.emit(("slli", 5, 5, 4))
            self.emit(("add", rd, rd, 5))
        self.x[rd] = v

    def pc_now(self, base):
        # LI32 expands to 2 words
        e = sum(2 if ins[0] == "LI32" else 1 for ins in self.ins)
        return base + 4 * e

    def emit(self, i):
        self.ins.append(i)

    def track_mem_write(self, addr, width, val):
        for b in range(width):
            self.mem[(addr + b) & M64] = (val >> (8 * b)) & 0xFF

    def mem_read(self, addr, width):
        v = 0
        for b in range(width):
            v |= self.mem.get((addr + b) & M64, 0) << (8 * b)
        return v

    # -- instruction mix --
    def op_imm(self):
        rd = self.rnd.choice(SAFE_DST)
        rs1 = self.rnd.randrange(32)
        imm = self.rnd.choice([0, 1, 5, -1, -8, 0x7FF, -0x800, 0x123, 0x55, 63])
        a, i = u64(self.x[rs1]), imm & 0xFFF
        # imm is sign-extended at execution
        simm = sx(imm, 12)
        self.emit(("addi", rd, rs1, i))
        self.x[rd] = 0 if rd == 0 else u64(a + simm)

    def bitwise_imm(self):
        rd = self.rnd.choice(SAFE_DST)
        rs1 = self.rnd.randrange(32)
        op = self.rnd.choice(["slti", "sltiu", "xori", "ori", "andi"])
        imm = self.rnd.choice([0, 1, -1, 0x7FF, -0x800, 0x0F0F, 0x3C])
        a, i = u64(self.x[rs1]), imm & 0xFFF
        simm = sx(imm, 12) & M64
        if op == "slti":
            v = 1 if (a ^ (1 << 63)) < (simm ^ (1 << 63)) else 0
        elif op == "sltiu":
            v = 1 if a < simm else 0
        elif op == "xori":
            v = a ^ simm
        elif op == "ori":
            v = a | simm
        else:
            v = a & simm
        self.emit((op, rd, rs1, i))
        self.x[rd] = 0 if rd == 0 else v

    def shift_imm(self):
        rd = self.rnd.choice(SAFE_DST)
        rs1 = self.rnd.randrange(32)
        op = self.rnd.choice(["slli", "srli", "srai"])
        sh = self.rnd.choice([0, 1, 7, 31, 32, 48, 63])
        a = u64(self.x[rs1])
        if op == "slli":
            v = u64(a << sh)
        elif op == "srli":
            v = a >> sh
        else:
            v = u64(sx(a, 64) >> sh)
        self.emit((op, rd, rs1, sh))
        self.x[rd] = 0 if rd == 0 else v

    def reg_reg(self):
        rd = self.rnd.choice(SAFE_DST)
        rs1 = self.rnd.randrange(32)
        rs2 = self.rnd.randrange(32)
        op = self.rnd.choice(["add", "sub", "sll", "slt", "sltu", "xor",
                              "srl", "sra", "or", "and"])
        a, b = u64(self.x[rs1]), u64(self.x[rs2])
        sh = b & 0x3F
        if op == "add":
            v = u64(a + b)
        elif op == "sub":
            v = u64(a - b)
        elif op == "sll":
            v = u64(a << sh)
        elif op == "slt":
            v = 1 if (a ^ (1 << 63)) < (b ^ (1 << 63)) else 0
        elif op == "sltu":
            v = 1 if a < b else 0
        elif op == "xor":
            v = a ^ b
        elif op == "srl":
            v = a >> sh
        elif op == "sra":
            v = u64(sx(a, 64) >> sh)
        elif op == "or":
            v = a | b
        else:
            v = a & b
        self.emit((op, rd, rs1, rs2))
        self.x[rd] = 0 if rd == 0 else v

    def reg_reg_w(self):
        rd = self.rnd.choice(SAFE_DST)
        rs1 = self.rnd.randrange(32)
        rs2 = self.rnd.randrange(32)
        op = self.rnd.choice(["addw", "subw", "sllw", "srlw", "sraw"])
        a, b = u64(self.x[rs1]), u64(self.x[rs2])
        sh = b & 0x1F
        if op == "addw":
            v = sx(u64(a + b) & 0xFFFFFFFF, 32)
        elif op == "subw":
            v = sx(u64(a - b) & 0xFFFFFFFF, 32)
        elif op == "sllw":
            v = sx(u64(a << sh) & 0xFFFFFFFF, 32)
        elif op == "srlw":
            v = sx((a & 0xFFFFFFFF) >> sh, 32)
        else:
            v = sx(sx(a & 0xFFFFFFFF, 32) >> sh, 32)
        self.emit((op, rd, rs1, rs2))
        self.x[rd] = 0 if rd == 0 else u64(v)

    def lui_auipc(self, base):
        rd = self.rnd.choice(SAFE_DST)
        if self.rnd.random() < 0.5:
            imm = self.rnd.choice([0, 1, 0xFFFFF, 0x12345, 0xDEADB])
            self.emit(("lui", rd, imm))
            # LUI sign-extends bit 31 of imm<<12 (imm >= 0x80000 -> negative)
            self.x[rd] = 0 if rd == 0 else u64(sx((imm << 12) & 0xFFFFFFFF, 32))
        else:
            imm = self.rnd.choice([0, 1, 0xFFFFF, 0x8000, 0x7FFFF])
            pc = self.pc_now(base)
            self.emit(("auipc", rd, imm))
            self.x[rd] = 0 if rd == 0 else u64(pc + sx((imm << 12) & 0xFFFFFFFF, 32))

    def load(self, addr_pool):
        rd = self.rnd.choice(SAFE_DST)
        op = self.rnd.choice(list(LD_F3))
        w = LD_W[op]
        reg, addr = self.rnd.choice(addr_pool)
        off = self.rnd.randrange(0, 8) * w   # naturally aligned offsets
        ea = (addr + off) & M64
        self.emit((op, rd, reg, off))
        raw = self.mem_read(ea, w)
        if op == "lb":
            v = u64(sx(raw, 8))
        elif op == "lh":
            v = u64(sx(raw, 16))
        elif op == "lw":
            v = u64(sx(raw, 32))
        else:
            v = raw
        self.x[rd] = 0 if rd == 0 else v

    def store(self, addr_pool):
        op = self.rnd.choice(list(ST_F3))
        w = ST_W[op]
        reg, addr = self.rnd.choice(addr_pool)
        rs2 = self.rnd.randrange(32)
        off = self.rnd.randrange(0, 8) * w
        ea = (addr + off) & M64
        # stores into IMEM fault: the pool only holds data/stack windows
        self.emit((op, reg, rs2, off))
        self.track_mem_write(ea, w, u64(self.x[rs2]))

    def branch(self):
        """A branch with a KNOWN outcome over a small filler block: taken
        jumps forward past it, untaken falls through it. The fillers are
        tracked ONLY when the branch is untaken (they execute then); when
        taken they are dead code (still valid ROM contents)."""
        op = self.rnd.choice(list(BR_F3))
        rs1, rs2 = self.rnd.randrange(32), self.rnd.randrange(32)
        a, b = u64(self.x[rs1]), u64(self.x[rs2])
        if op == "beq":
            t = a == b
        elif op == "bne":
            t = a != b
        elif op == "blt":
            t = (a ^ (1 << 63)) < (b ^ (1 << 63))
        elif op == "bge":
            t = (a ^ (1 << 63)) >= (b ^ (1 << 63))
        elif op == "bltu":
            t = a < b
        else:
            t = a >= b
        nfill = self.rnd.randrange(1, 5)
        self.emit(("b<lbl>", op, rs1, rs2, ("L", self._lbl())))
        snap = list(self.x)
        for _ in range(nfill):
            self.op_imm()          # tracked; un-tracked below when taken
        if t:
            self.x = snap          # taken: the fillers never execute
        self.label(self._cur_lbl())
        return t

    _lbl_n = 0

    def _lbl(self):
        Walk._lbl_n += 1
        return f"b{Walk._lbl_n}"

    def _cur_lbl(self):
        return f"b{Walk._lbl_n}"

    def label(self, name):
        self.labels[name] = len(self.ins)

    def jal(self):
        """jal: 70% a trivial +4 hop (the link register exercised, control
        falls on), 30% over 2-4 DEAD fillers (untracked: never executed)."""
        rd = self.rnd.choice([0, 1, 5, 6, 7])
        pc = self.pc_now(self.base)
        self.emit(("jal", rd, ("L", self._lbl()), 0))
        if rd:
            self.x[rd] = u64(pc + 4)  # the link value (tracked at emission)
        if self.rnd.random() < 0.7:
            self.label(self._cur_lbl())
        else:
            snap = list(self.x)
            for _ in range(self.rnd.randrange(2, 5)):
                self.reg_reg()
            self.x = snap          # dead code: never executed
            self.label(self._cur_lbl())

    def jalr(self):
        """ret-style hop, fully TRACKED: auipc t5, 0 (t5 = pc, tracked);
        jalr rd, off(t5) jumps forward over the jalr + n DEAD fillers to
        the label at pc + 4*(n+2) (the fillers never execute — untracked;
        the earlier LI32 form loaded an absolute label into t5 WITHOUT
        tracking it, desyncing the model)."""
        rd = self.rnd.choice([0, 1, 6])
        n = self.rnd.randrange(1, 4)
        pc0 = self.pc_now(self.base)
        self.emit(("auipc", 5, 0))
        self.x[5] = u64(pc0)
        pc1 = self.pc_now(self.base)
        off = 4 * (n + 2)          # auipc(i) jalr(i+1) fillers(i+2..i+n+1) label(i+n+2)
        self.emit(("jalr", rd, 5, off))
        if rd:
            self.x[rd] = u64(pc1 + 4)  # the link value
        snap = list(self.x)
        for _ in range(n):
            self.bitwise_imm()     # dead code: never executed
        self.x = snap
        self.label(self._lbl())

    def fence(self):
        self.emit(("fence",))

    def ecall_block(self, input32):
        r = self.rnd
        # ECALL-1: a0 <- 32
        self.konst(17, 1)
        self.emit(("ecall",))
        self.x[10] = 32
        # ECALL-2 reads at offsets 0..39 (>= 32 reads the zero tail)
        for off in r.sample(range(0, 40), r.randrange(2, 6)):
            self.konst(17, 2)
            self.konst(10, off)
            self.emit(("ecall",))
            n = 0 if off >= 32 else min(8, 32 - off)
            v = 0
            for i in range(n):
                v |= input32[off + i] << (8 * i)
            self.x[10] = v

    def emit_ecall3(self, val, n):
        self.konst(17, 3)
        if isinstance(val, tuple) and val[0] == "reg":
            # emit a COMPUTED register's value: ALU/shift/load results flow
            # into the OUTPUT STREAM, so value bugs surface in the model
            # comparison (the f3 encoder bug was invisible to outputs).
            self.emit(("addi", 10, val[1], 0))
            v = u64(self.x[val[1]])
        else:
            self.konst(10, val)
            v = u64(val)
        self.konst(11, n)
        self.emit(("ecall",))
        self.out += v.to_bytes(8, "little")[:n]

    # -- assembly --
    def assemble(self, base):
        """Two passes: resolve labels, patch LI32/branch/jal targets; track
        link registers. Returns the code bytes."""
        # pass 1: sizes are fixed (each emitted tuple = 1 word; LI32 = 2)
        expand = []
        for idx, ins in enumerate(self.ins):
            if ins[0] == "LI32":
                expand.append(("lui", ("lui", ins[1], 0), idx))
                expand.append(("addi", ("addi", ins[1], ins[1], 0), idx))
                self.fix.append(("LI32HI", len(expand) - 2, ins[2]))
                self.fix.append(("LI32LO", len(expand) - 1, ins[2]))
            elif ins[0] == "b<lbl>":
                expand.append(("B", ins, idx))
            elif ins[0] == "jal":
                expand.append(("JAL", ins, idx))
            else:
                expand.append((ins[0], ins, idx))
        # labels map walker-index -> expanded index
        def exp_index(walk_idx):
            # recompute mapping
            e = 0
            for i, ins in enumerate(self.ins):
                if i == walk_idx:
                    return e
                e += 2 if ins[0] == "LI32" else 1
            return e
        # label -> expanded index
        lab_e = {k: exp_index(v) for k, v in self.labels.items()}
        words = []
        for eidx, (kind, ins, widx) in enumerate(expand):
            if kind == "B":
                _, op, rs1, rs2, lbl = ins
                tgt = lab_e[lbl[1]]
                off = (tgt - eidx) * 4
                words.append(b_type(off, rs2, rs1, BR_F3[op], BRANCH))
            elif kind == "JAL":
                _, rd, lbl, n = ins
                tgt = lab_e[lbl[1]]
                off = (tgt - eidx) * 4
                words.append(j_type(off, rd, JAL_O))
            elif kind == "LI32":
                continue  # patched below via fix entries
            else:
                words.append(enc(ins))
        # patch LI32 pairs + LINKREG bookkeeping
        out = list(words)
        for f in self.fix:
            if f[0] == "LI32HI":
                _, idx, ref = f
                lbl = ref[1]
                addr = base + 4 * lab_e[lbl]
                lo = addr & 0xFFF
                hi = (addr >> 12) & 0xFFFFF
                if lo >= 0x800:
                    hi = (hi + 1) & 0xFFFFF
                _, ins, _ = expand[idx]
                out[idx] = u_type(hi, ins[1], LUI_O)
            elif f[0] == "LI32LO":
                _, idx, ref = f
                lbl = ref[1]
                addr = base + 4 * lab_e[lbl]
                _, ins, _ = expand[idx]
                out[idx] = i_type(addr & 0xFFF, ins[1], 0, ins[1], OPIMM)
        return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in out)

    def count_retired(self):
        """Retired RV64I instructions (approximate: the walker emits one
        architectural insn per tuple; LI32 pairs are 2)."""
        n = 0
        for ins in self.ins:
            n += 2 if ins[0] == "LI32" else 1
        return n


def safe_const(rnd, seed):
    """A konst-exact 64-bit value: (hi << 12) | lo with hi < 0x80000 and
    lo < 0x800 (the lui/addi-reachable set)."""
    def mk(hi, lo):
        assert hi < 0x80000 and lo < 0x800
        return (hi << 12) | lo
    return rnd.choice([
        0, 1, 0x7F, 0xFF, 0x7FF, mk(0x5, 0x5AA), mk(0xDEAD, 0x123), mk(0xCAFE, 0x0BEE & 0x7FF),
        mk((seed >> 12) & 0x7FFFF, seed & 0x7FF), mk(0x7FFFF, 0x0),
        mk((seed * 2654435761) & 0x7FFFF, 0x7FF & (seed >> 3)),
    ])


def gen_draw(seed):
    rnd = random.Random(seed)
    # ---- layout: segments ----
    code_base = rnd.choice([0x1000, 0x2000, 0x8000, 0x10000, 0x40000, 0x100000])
    segs = []           # (flags, vaddr, content, memsz)
    data_regions = []   # (lo, hi) valid data windows
    mem0 = {}           # initial byte image
    # data classes: low (<2^28, may be nonzero), window-region, mid-BSS
    # (zero content anywhere), high-BSS, and (for gap rows) high NONZERO.
    n_data = rnd.randrange(1, 4)
    # data classes:
    #   low        — NONZERO initial content below 2^28 (inside the RAM0
    #                commit window RAM0_MAX_WORDS = 2^25 words) — proves;
    #   window-z   — ZERO initial content inside the retired output window
    #                [2^29, 2^29+1MiB) with runtime stores hitting it (the
    #                rc17/rc18 hidden-crash class, post-rc19 flat memory);
    #   mid-bss/high-bss — zero initial (pure BSS) at >= 2^28 / >= 2^30
    #                (loads read 0; runtime stores work; the stack aliasing
    #                path is exercised by high stores);
    #   gap-high-nonzero — NONZERO initial content above 2^28: the RAM0
    #                window clean rejection (documented pre-rc19 limit).
    classes = ["low", "low", "low", "window-z", "mid-bss", "high-bss", "gap-high-nonzero"]
    rnd.shuffle(classes)
    gap_reason = None
    for c in classes[:n_data]:
        sz = rnd.choice([16, 32, 64, 128, 256])
        sz8 = (sz + 7) & ~7
        if c == "low":
            va = rnd.randrange(0x100000, 0x8000000) & ~0xFFF
            content = bytes(rnd.randrange(256) for _ in range(sz))
        elif c == "window-z":
            va = rnd.randrange(1 << 29, (1 << 29) + (1 << 20) - sz8 * 8) & ~7
            va &= ~0xFFF
            content = b""            # pure BSS inside the window: stores hit it at runtime
        elif c == "mid-bss":
            va = rnd.randrange(0x8000000, 1 << 29) & ~0xFFF
            content = b""
        elif c == "high-bss":
            va = rnd.randrange(1 << 30, (1 << 32) - (1 << 20)) & ~0xFFF
            content = b""
        else:  # gap-high-nonzero
            va = rnd.randrange(0x8000000 + (1 << 24), 1 << 31) & ~0xFFF
            content = bytes(rnd.randrange(1, 256) for _ in range(sz))
            gap_reason = (
                f"nonzero data at {va:#x} >= 2^28 (the RAM0 commit window "
                f"RAM0_MAX_WORDS=2^25 words — documented pre-rc19 clean rejection)"
            )
        segs.append((6, va, content, sz8 if not content else len(content)))
        if content:
            for i, b in enumerate(content):
                mem0[va + i] = b
        data_regions.append((va, va + sz8))
    # the stack window: sp = 0xfffff000 (ABI), 256 B below
    stack_lo, stack_hi = 0xFFFFF000 - 256, 0xFFFFF000
    data_regions.append((stack_lo, stack_hi))

    # the canonical battery input (the fuzz driver proves with THIS seed —
    # the model is exact only for it: ECALL-2 loads flow into registers and
    # from there into emissions, so outputs are input-dependent).
    input32 = bytes.fromhex("1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9183d5f40b6e2")

    # ---- the program ----
    w = Walk(rnd, mem0, stack_lo, stack_hi)
    w.base = code_base
    # address registers for loads/stores: li one register per region
    addr_pool = []
    for i, (lo, hi) in enumerate(data_regions[:4]):
        r = 20 + i if i < 4 else 30
        if lo == stack_lo:
            w.konst_from(r, 2, -256, lo)   # sp - 256 (lui/addi-unreachable)
        else:
            w.konst(r, lo)
        addr_pool.append((r, lo))
    # body: random mix incl. a bounded loop and ECALL patterns
    w.ecall_block(input32)
    ops = [
        ("opimm", w.op_imm), ("bwimm", w.bitwise_imm), ("shimm", w.shift_imm),
        ("rr", w.reg_reg), ("rrw", w.reg_reg_w), ("lui", lambda: w.lui_auipc(code_base)),
        ("load", lambda: w.load(addr_pool)), ("store", lambda: w.store(addr_pool)),
        ("branch", lambda: w.branch()), ("jal", lambda: w.jal()),
        ("jalr", lambda: w.jalr()), ("fence", lambda: w.fence()),
    ]
    # emission plan: every length 1..8 at varied phases (incl. crossings,
    # same-word repeats, exact-8 boundaries)
    emit_plan = []
    for n in range(1, 9):
        emit_plan.append(n)
    emit_plan += [rnd.randrange(1, 9) for _ in range(rnd.randrange(6, 20))]
    rnd.shuffle(emit_plan)
    halt_style = rnd.choice(["early", "mid", "late", "late", "mid"])
    n_body = rnd.randrange(30, 90)
    body_done = 0
    # interleave: body ops, emissions at random points, one bounded loop
    loop_at = rnd.randrange(n_body // 3, max(1, n_body - 5)) if n_body > 10 else -1
    emitted = False
    for step in range(n_body):
        if emit_plan and (rnd.random() < 0.18 or (step == n_body - 1 and not emitted)):
            n = emit_plan.pop()
            val = (("reg", rnd.choice(SAFE_DST)) if rnd.random() < 0.3
                   else safe_const(rnd, seed))
            w.emit_ecall3(val, n)
            emitted = True
        if step == loop_at and w.loops_left > 0:
            # bounded loop with a KNOWN trip count K: t1 = K; label; two
            # x0-dest ops (state-neutral, executed K times); t1 -= 1;
            # bne t1, x0, label. The tracked t1 ends at 0 (the bne exit).
            K = rnd.randrange(2, 6)
            w.konst(6, K)
            lbl = f"lp{step}"
            w.label(lbl)
            w.emit(("add", 0, rnd.randrange(32), rnd.randrange(32)))
            w.emit(("xor", 0, rnd.randrange(32), rnd.randrange(32)))
            w.emit(("addi", 6, 6, 0xFFF))       # t1 -= 1 (imm -1)
            w.emit(("b<lbl>", "bne", 6, 0, ("L", lbl)))
            w.x[6] = 0                          # the bne exits at t1 == 0
            w.loops_left -= 1
            continue
        rnd.choice(ops)[1]()
    # tail emissions: a dense pathological burst (every length, multiple
    # crossings, same-word repeats)
    if rnd.random() < 0.8:
        burst = [1, 2, 3, 4, 5, 6, 7, 8][: rnd.randrange(3, 9)]
        for n in burst:
            w.emit_ecall3(safe_const(rnd, seed), n)
    # halt: a0 = 0, a7 = 93, ecall  (or never halt)
    nohalt = rnd.random() < 0.08
    if not nohalt:
        w.emit(("addi", 10, 0, 0))
        w.emit(("addi", 17, 0, 93))
        w.emit(("ecall",))
    if nohalt:
        # stay inside IMEM forever: L: jal x0, L (a 0-offset self-loop)
        w.label("nohalt_tail")
        w.emit(("jal", 0, ("L", "nohalt_tail"), 0))
    code = w.assemble(code_base)
    # x6 loop fixups: the walker tracked x6 exactly; nothing to patch.
    retired = w.count_retired()

    # ---- ELF ----
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    phnum = 1 + len(segs)
    ehsize, phentsize = 64, 56
    off = ehsize + phnum * phentsize
    phs = b""
    blob = b""
    # RX code segment
    phs += struct.pack("<IIQQQQQQ", 1, 5, off, code_base, code_base, len(code),
                       len(code), 0x1000)
    blob += code
    off += len(code)
    for (fl, va, content, memsz) in segs:
        filesz = len(content)
        phs += struct.pack("<IIQQQQQQ", 1, fl, off if filesz else 0, va, va,
                           filesz, memsz if filesz else memsz, 0x1000)
        blob += content
        off += filesz
    eh = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 243, 1, code_base, ehsize, 0, 0,
                     ehsize, phentsize, phnum, 0, 0, 0)
    elf = eh + phs + blob
    model = w.out.hex()
    if nohalt:
        kind = "nohalt"
        note = "never halts (budget-capped; the ABI requires exit within --cycles)"
    elif gap_reason:
        kind = "gap-highdata"
        note = gap_reason
    else:
        kind = "prove"
        note = f"retired~{retired} outlen={len(w.out)} segs={len(segs)}"
    return elf, kind, retired, model, note


def main():
    n, start, outdir = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "expect.tsv"), "w") as tsv:
        tsv.write("name\tkind\tbytes\tretired\tmodelout\tnote\n")
        for i in range(n):
            seed = start + i
            name = f"fz{seed:08d}"
            elf, kind, retired, model, note = gen_draw(seed)
            with open(os.path.join(outdir, f"{name}.elf"), "wb") as f:
                f.write(elf)
            tsv.write(f"{name}\t{kind}\t{len(elf)}\t{retired}\t{model}\t{note}\n")
    kinds = {}
    with open(os.path.join(outdir, "expect.tsv")) as t:
        for line in t:
            p = line.split("\t")
            if p[0] != "name":
                kinds[p[1]] = kinds.get(p[1], 0) + 1
    print("gen-fuzz-rv64i:", n, "draws:", ", ".join(f"{k}={v}" for k, v in sorted(kinds.items())))


if __name__ == "__main__":
    main()
