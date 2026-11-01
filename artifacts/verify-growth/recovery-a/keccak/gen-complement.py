#!/usr/bin/env python3
# gen_k_s4.py — whole-program RV64I asm keccak-f1600 guest generator.
#
# ONE global_asm! block is the entire guest (no Rust codegen in the hot
# path, no asm operands): all text registers except x0/sp/x2/x17(a7) usable.
#   homes  : x1, x3, x4, x8, x9        (theta c/d + chi temps)
#   scratch: x7
#   lanes 0..22 -> x10..x16, x18..x31, x5, x6 ; lanes 23,24 parked on stack
#   (a0=x10=lane 0 for the emit trick; a1=x11=lane 1 saved before emits)
# Round (r>=1): c 20xor+2ld + d 13 + rho-pi 24 edges + chi 50+4 + iota 3.
# Round 0 specialized (lanes 4..24 zero). Everything simulated + verified
# against the commission-spec reference round function.
import re, random, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]

SPEC = ROOT / 'guests/tests/workloads.rs'
OUT = Path(__file__).resolve().parent / 'complement/main.rs'
OUT.parent.mkdir(exist_ok=True)

txt = open(SPEC).read()
i = txt.index('const KECCAK_RC'); j = txt.index('\n];', i)
RC = [int(v, 16) for v in re.findall(r'0x[0-9a-fA-F]+', txt[i:j])]
i = txt.index('const KECCAK_R:'); j = txt.index('\n];', i)
rows = [ln.strip() for ln in txt[i:j].splitlines() if ln.strip().startswith('[')]
R = [[int(v.strip()) for v in row.split(']')[0].lstrip('[').split(',')] for row in rows]
assert len(RC) == 24 and len(R) == 5 and all(len(r) == 5 for r in R)
MASK = (1 << 64) - 1

def rot(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK if n else x

def ref_round(a, rnd):
    a = list(a)
    c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
    d = [c[(x + 4) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
    b = [0] * 25
    for x in range(5):
        for y in range(5):
            b[y + 5 * ((2 * x + 3 * y) % 5)] = rot(a[x + 5 * y] ^ d[x], R[x][y])
    for y in range(5):
        for x in range(5):
            a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]) & MASK
    a[0] ^= RC[rnd]
    return a

f = {}
for y in range(5):
    for x in range(5):
        f[y + 5 * ((2 * x + 3 * y) % 5)] = x + 5 * y
f[0] = 0
inv = {v: k for k, v in f.items()}
cycle = [1]
while inv[cycle[-1]] != 1:
    cycle.append(inv[cycle[-1]])
assert len(cycle) == 24

def rot_of(lane):
    return R[lane % 5][lane // 5]

LANES = ([f'x{10 + k}' for k in range(7)]      # lanes 0..6  -> x10..x16
         + [f'x{18 + k}' for k in range(14)]   # lanes 7..20 -> x18..x31
         + ['x5', 'x6'])                       # lanes 21, 22
assert len(LANES) == 23 and len(set(LANES)) == 23
HOMES = ['x1', 'x3', 'x4', 'x8', 'x9']
SCR = 'x7'
PARK = {23: -96, 24: -104}          # parked lane stack slots
S0 = -112                            # d-seq c0 save
BRK = -120                           # rho-pi break

lines = []

class Sim:
    def __init__(self):
        self.regs = {f'x{k}': 0 for k in range(32)}
        self.mem = {}
        self.out = []
        self.ops = 0
    def apply(self, op):
        self.ops += 1
        p = op.replace(',', ' ').split()
        o = p[0]
        if o == 'xor':
            self.regs[p[1]] = self.regs[p[2]] ^ self.regs[p[3]]
        elif o in ('and', 'or'):
            self.regs[p[1]] = (self.regs[p[2]] & self.regs[p[3]]) if o == 'and' else (self.regs[p[2]] | self.regs[p[3]])
        elif o == 'xori':
            self.regs[p[1]] = self.regs[p[2]] ^ (int(p[3]) & MASK)
        elif o == 'andn':
            self.ops += 1  # xori + and in RV64I
            self.regs[p[1]] = (~self.regs[p[3]]) & self.regs[p[2]] & MASK
        elif o == 'rori':
            self.ops += 2 if int(p[3]) else 0
            self.regs[p[1]] = rot(self.regs[p[2]], 64 - int(p[3]))
        elif o == 'mv':
            self.regs[p[1]] = self.regs[p[2]]
        elif o == 'li':
            self.regs[p[1]] = int(p[2], 0) & MASK
        elif o == 'sd':
            off = int(p[2].split('(')[0]); self.mem[off] = self.regs[p[1]]
        elif o == 'ld':
            off = int(p[2].split('(')[0]); self.regs[p[1]] = self.mem.get(off, 0)
        elif o == 'ldrc':
            self.regs[p[1]] = RC[int(p[2])]; self.ops += 1
        elif o == 'ecall':
            a7 = self.regs['x17']
            if a7 == 2:
                self.regs['x10'] = self.seed_w[self.regs['x10']]
            elif a7 == 3:
                assert self.regs['x11'] == 8
                self.out += list(self.regs['x10'].to_bytes(8, 'little'))
            elif a7 == 93:
                assert self.regs['x10'] == 0, 'exit nonzero'
            else:
                raise AssertionError('ecall a7')
        else:
            raise AssertionError(f'op {op}')

sim = Sim()

def emit(op):
    lines.append('    "{}",'.format(op))
    sim.apply(op)

def lane_state():
    return [sim.regs[r] for r in LANES] + [sim.mem.get(PARK[23], 0), sim.mem.get(PARK[24], 0)]

def check(rnd, before):
    want = ref_round(before, rnd)
    got = [v ^ (MASK if k in COMPLEMENT else 0) for k, v in enumerate(lane_state())]
    assert want == got, f'round {rnd}: ' + '; '.join(
        f'lane {k} want {want[k]:016x} got {got[k]:016x}' for k in range(25) if want[k] != got[k])

# ---- prologue
SEED = [random.Random(1600 + i).getrandbits(64) for i in range(4)]
sim.seed_w = {8 * k: SEED[k] for k in range(4)}
emit('li x17, 2')
emit('li x10, 8');  emit('ecall'); emit(f'mv {LANES[1]}, x10')
emit('li x10, 16'); emit('ecall'); emit(f'mv {LANES[2]}, x10')
emit('li x10, 24'); emit('ecall'); emit(f'mv {LANES[3]}, x10')
emit('li x10, 0');  emit('ecall')  # lane 0 = x10
state = [0] * 25
state[:4] = SEED
assert lane_state() == state

# lane access helpers --------------------------------------------------
def ld_lane(lane, reg):
    if lane in PARK:
        emit(f'ld {reg}, {PARK[lane]}(sp)')
    else:
        emit(f'mv {reg}, {LANES[lane]}')

def st_lane_sd(lane, reg):  # store reg's value to a parked lane slot
    emit(f'sd {reg}, {PARK[lane]}(sp)')

# ---- theta d-sequence (rounds >= 1)
def d_seq():
    A, B, C, D, E = HOMES
    emit(f'mv {SCR}, {E}')
    emit(f'rori {E}, {B}, 63')
    emit(f'xor {E}, {E}, {SCR}')   # E = d0
    emit(f'rori {SCR}, {SCR}, 63')
    emit(f'xor {SCR}, {SCR}, {C}') # SCR = d3
    emit(f'rori {C}, {C}, 63')
    emit(f'sd {A}, {S0}(sp)')
    emit(f'xor {A}, {A}, {C}')     # A = d1
    emit(f'rori {C}, {D}, 63')
    emit(f'xor {B}, {B}, {C}')     # B = d2
    emit(f'ld {C}, {S0}(sp)')
    emit(f'rori {C}, {C}, 63')
    emit(f'xor {D}, {D}, {C}')     # D = d4
    return {0: HOMES[4], 1: HOMES[0], 2: HOMES[1], 3: SCR, 4: HOMES[3]}

def rho_pi(dmap, zero):
    v0 = cycle[0]
    if v0 not in zero:
        emit(f'sd {LANES[v0]}, {BRK}(sp)')
    for v in reversed(cycle):
        dst = inv[v]
        amt = (64 - rot_of(v)) % 64
        dh = dmap[v % 5]
        if dst in PARK:
            if v in zero:
                emit(f'rori {HOMES[2]}, {dh}, {amt}')
            else:
                emit(f'xor {HOMES[2]}, {LANES[v]}, {dh}')
                emit(f'rori {HOMES[2]}, {HOMES[2]}, {amt}')
            st_lane_sd(dst, HOMES[2])
            continue
        dstr = LANES[dst]
        if v in zero:
            if amt:
                emit(f'rori {dstr}, {dh}, {amt}')
            else:
                emit(f'mv {dstr}, {dh}')
        elif v == 24 or v == 23:
            emit(f'ld {dstr}, {PARK[v]}(sp)')
            emit(f'xor {dstr}, {dstr}, {dh}')
            if amt:
                emit(f'rori {dstr}, {dstr}, {amt}')
        elif v == v0:
            emit(f'ld {dstr}, {BRK}(sp)')
            emit(f'xor {dstr}, {dstr}, {dh}')
            if amt:
                emit(f'rori {dstr}, {dstr}, {amt}')
        else:
            emit(f'xor {dstr}, {LANES[v]}, {dh}')
            if amt:
                emit(f'rori {dstr}, {dstr}, {amt}')
    emit(f'xor {LANES[0]}, {LANES[0]}, {dmap[0]}')

COMPLEMENT = {1, 2, 8, 12, 17, 20}
def after_linear(mask):
    p = [sum(i in mask for i in range(x,25,5)) % 2 for x in range(5)]
    return {inv[v] for v in range(25) if ((v in mask) ^ bool(p[(v%5-1)%5]) ^ bool(p[(v%5+1)%5]))}

# For X=a xor mask_a, Y=b xor mask_b, Z=c xor mask_c, derive
# output X xor ((~Y)&Z) xor mask_out exactly. Each term costs 2 or3
# RV64I instructions; complementary mixed inputs use De Morgan.
def term(dst, b, c, m1, m2, k):
    flip = False
    if (m1,m2)==(1,0):
        emit(f'and {dst}, {b}, {c}')
        flip = bool(k)
    elif (m1,m2)==(0,1):
        emit(f'or {dst}, {b}, {c}')
        flip = not bool(k)
    else:
        negate_b = not bool(m1)
        if k: negate_b = not negate_b
        neg = b if negate_b else c
        other = c if negate_b else b
        emit(f'xori {dst}, {neg}, -1')
        emit(f'{"or" if k else "and"} {dst}, {other}, {dst}')
    return flip

def chi(mask):
    t = [HOMES[0], HOMES[1], HOMES[2]]
    for y in range(5):
        if y == 4:
            b = [LANES[20], LANES[21], LANES[22], HOMES[3], SCR]
            emit(f'ld {HOMES[3]}, {PARK[23]}(sp)')
            emit(f'ld {SCR}, {PARK[24]}(sp)')
        else:
            b = [LANES[y * 5 + j] for j in range(5)]
        pending = []
        for j in range(5):
            dst = t[j] if j<3 else t[2]
            a,b1,b2 = [b[(j+d)%5] for d in range(3)]
            flip = term(dst,b1,b2,int((y*5+(j+1)%5) in mask),int((y*5+(j+2)%5) in mask),int((y*5+j) in mask)^int((y*5+j) in COMPLEMENT))
            if j>=2:
                emit(f'xor {a}, {a}, {dst}')
                if flip: emit(f'xori {a}, {a}, -1')
            else:
                pending.append((a,dst,flip))
        for a,dst,flip in pending:
            emit(f'xor {a}, {a}, {dst}')
            if flip: emit(f'xori {a}, {a}, -1')
        if y == 4:
            emit(f'sd {HOMES[3]}, {PARK[23]}(sp)')
            emit(f'sd {SCR}, {PARK[24]}(sp)')

def iota(rnd):
    emit(f'ldrc {HOMES[0]}, {rnd}')
    emit(f'xor {LANES[0]}, {LANES[0]}, {HOMES[0]}')

# ---- round 0
def round0():
    L = LANES
    A, B, C, D, E = HOMES
    emit(f'rori {E}, {L[1]}, 63')
    emit(f'rori {B}, {L[2]}, 63')
    emit(f'xor {A}, {L[0]}, {B}')
    emit(f'rori {B}, {L[3]}, 63')
    emit(f'xor {B}, {L[1]}, {B}')
    emit(f'rori {C}, {L[0]}, 63')
    emit(f'xor {D}, {L[3]}, {C}')
    emit(f'mv {SCR}, {L[2]}')
    dmap = {0: E, 1: A, 2: B, 3: SCR, 4: D}
    rho_pi(dmap, set(range(4, 25)))
    chi(set())
    iota(0)

round0()
check(0, state)
state = ref_round(state, 0)

# ---- rounds 1..23
for rnd in range(1, 24):
    for x in range(5):
        h = HOMES[x]
        emit(f'xor {h}, {LANES[x]}, {LANES[x + 5]}')
        emit(f'xor {h}, {h}, {LANES[x + 10]}')
        emit(f'xor {h}, {h}, {LANES[x + 15]}')
        top = x + 20
        if top in PARK:
            emit(f'ld {SCR}, {PARK[top]}(sp)')
            emit(f'xor {h}, {h}, {SCR}')
        else:
            emit(f'xor {h}, {h}, {LANES[top]}')
    dmap = d_seq()
    rho_pi(dmap, set())
    chi(after_linear(COMPLEMENT))
    iota(rnd)
    check(rnd, state)
    state = ref_round(state, rnd)

for k in sorted(COMPLEMENT):
    if k in PARK:
        emit(f'ld x10, {PARK[k]}(sp)')
        emit('xori x10, x10, -1')
        emit(f'sd x10, {PARK[k]}(sp)')
    else:
        emit(f'xori {LANES[k]}, {LANES[k]}, -1')

# ---- epilogue
emit(f'mv {HOMES[0]}, {LANES[1]}')   # save lane 1 (a1=x11 will hold the byte count)
emit('li x11, 8')
emit('li x17, 3')
emit('ecall')                        # lane 0 already in a0
for k in range(1, 25):
    if k == 1:
        emit(f'mv x10, {HOMES[0]}')
    elif k in PARK:
        emit(f'ld x10, {PARK[k]}(sp)')
    else:
        emit(f'mv x10, {LANES[k]}')
    emit('ecall')
emit('li x17, 93')
emit('li x10, 0')
emit('ecall')

exp_out = b''.join((v & MASK).to_bytes(8, 'little') for v in state)
assert bytes(sim.out) == exp_out, 'output mismatch'
print(f'VERIFIED: {sim.ops} retired (sim), {len(lines)} asm lines', file=sys.stderr)

# ---- emit Rust source
rc_quads = '\n'.join(
    '    ".quad {:#x}, {:#x}, {:#x}, {:#x}",'.format(RC[i], RC[i + 1], RC[i + 2], RC[i + 3])
    for i in range(0, 24, 4))
asm_lines = []
for ln in lines:
    op = ln.strip().strip(',').strip('\"')
    if op.startswith('ldrc'):
        parts = op.replace(',', ' ').split()
        reg, n = parts[1], parts[2]
        off = 8 * int(n)
        suffix = f'+{off}' if off else ''
        asm_lines.append('    "lui ' + reg + ', %hi(.Lkrc_tab' + suffix + ')",')
        asm_lines.append('    "ld ' + reg + ', %lo(.Lkrc_tab' + suffix + ')(' + reg + ')",')
    elif op.startswith('rori'):
        _, dst, src, amt = op.replace(',', ' ').split()
        amt = int(amt)
        ops = [f'srli x17, {src}, {amt}', f'slli {dst}, {src}, {64-amt}', f'or {dst}, {dst}, x17'] if amt else [f'mv {dst}, {src}']
        asm_lines.extend('    "' + instr + '",' for instr in ops)
    elif op.startswith('andn'):
        _, dst, a, b = op.replace(',', ' ').split()
        asm_lines += [f'    "xori x17, {b}, -1",', f'    "and {dst}, {a}, x17",']
    else:
        asm_lines.append('    "{}",'.format(op))
body = '\n'.join(asm_lines)
src_rs = """//! keccak-f1600: lanes[x+5y] = [a,b,c,d,0,...,0]; apply all 24 rounds of
//! Keccak-f[1600]; emit all 25 lanes LE64. Correctness is enforced by the
//! build-time workload tests (guests/tests/workloads.rs) against the
//! commission-spec reference, plus the generator's per-round simulation.
//!
//! Complemented-lane recovery route (physical mask1,2,8,12,17,20).
//! Hand-scheduled whole-program asm (s4/guest-perf 2026-11-01, RV64I): one
//! global_asm block is the entire guest; no Rust codegen runs at runtime.
//! State: 23 lanes in registers, lanes 23-24 parked on the stack, five
//! theta/chi homes, scratch x7. Per round: theta c-chains (20 xor + 2 ld),
//! a 13-op d composition, rho-pi as pi's 24-cycle walked in reverse
//! (xor + three-instruction rotate per edge, one stack break), chi with xori/and (15 ops/row), iota
//! from a pc-relative rc table. Round 0 specializes the 21 zero lanes.
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".option norvc",
    ".section .text._start,\"ax\",@progbits",
    ".globl _start",
"_start:",
BODY
    ".section .rodata",
    ".align 3",
".Lkrc_tab:",
RCQ
);

// _start is defined by the global_asm block above; no Rust entry point.

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
"""
src_rs = src_rs.replace('BODY', body).replace('RCQ', rc_quads)
src_rs = src_rs.replace('.text._start,' + chr(34) + 'ax' + chr(34) + ',@progbits', '.text._start,' + chr(92) + chr(34) + 'ax' + chr(92) + chr(34) + ',@progbits')
open(OUT, 'w').write(src_rs)
print(f'wrote {OUT}', file=sys.stderr)
