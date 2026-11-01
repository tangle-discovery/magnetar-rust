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
ROOT = Path(__file__).resolve().parents[3]

SPEC = ROOT / 'guests/tests/workloads.rs'
OUT = Path(__file__).resolve().parent / 'sparse-mask-main.rs'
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
         + ['x5', 'x6', 'x2', 'x17'])                       # lanes 21, 22
assert len(LANES) == 25 and len(set(LANES)) == 25
HOMES = ['x1', 'x3', 'x4', 'x8', 'x9']
SCR = 'x7'
PARK = {}          # parked lane stack slots
S0 = -112                            # d-seq c0 save
BRK = -120                           # rho-pi break

LOC = {**{i:r for i,r in enumerate(LANES)}, **PARK}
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
        elif o in ('slli','srli'):
            self.regs[p[1]] = ((self.regs[p[2]] << int(p[3])) & MASK) if o=='slli' else (self.regs[p[2]] >> int(p[3]))
        elif o == 'mv':
            self.regs[p[1]] = self.regs[p[2]]
        elif o == 'li':
            self.regs[p[1]] = int(p[2], 0) & MASK
        elif o == 'sd':
            off = int(p[2].split('(')[0]); self.mem[off] = self.regs[p[1]]
        elif o == 'ld':
            off = int(p[2].split('(')[0]); self.regs[p[1]] = self.mem.get(off, 0)
        elif o == 'base_rc':
            self.regs['x2'] = 0x20000
        elif o == 'ldrc':
            self.regs[p[1]] = RC[int(p[2])]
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

ROT_SCR = SCR
def emit(op):
    if op.startswith('rori '):
        _,dst,src,amt=op.replace(',',' ').split();amt=int(amt)
        if not amt:
            if dst != src:emit(f'mv {dst}, {src}')
        else:
            assert ROT_SCR not in [dst,src]
            emit(f'srli {ROT_SCR}, {src}, {amt}')
            emit(f'slli {dst}, {src}, {64-amt}')
            emit(f'or {dst}, {dst}, {ROT_SCR}')
        return
    lines.append('    "{}",'.format(op))
    sim.apply(op)

def lane_state():
    return [sim.mem.get(LOC[i],0) if isinstance(LOC[i],int) else sim.regs[LOC[i]] for i in range(25)]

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
assert lane_state()[:4] == state[:4]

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
    # Registers are locations, not permanent lane numbers. Pi renames
    # the logical mapping at generation time; no runtime shuffle/cycle break.
    global LOC
    after = {}
    for v in range(25):
        loc = LOC[v]
        reg = HOMES[2] if isinstance(loc,int) else loc
        dh = dmap[v%5]
        if v in zero:
            amt = (64-rot_of(v))%64
            if amt: emit(f'rori {reg}, {dh}, {amt}')
            else: emit(f'mv {reg}, {dh}')
        else:
            if isinstance(loc,int):emit(f'ld {reg}, {loc}(sp)')
            emit(f'xor {reg}, {reg}, {dh}')
            amt = (64-rot_of(v))%64
            if amt:emit(f'rori {reg}, {reg}, {amt}')
        if isinstance(loc,int):emit(f'sd {reg}, {loc}(sp)')
        after[inv[v]] = loc
    LOC = after

COMPLEMENT = {1, 2, 8, 12, 17, 20}
def after_linear(mask):
    p = [sum(i in mask for i in range(x,25,5)) % 2 for x in range(5)]
    return {inv[v] for v in range(25) if ((v in mask) ^ bool(p[(v%5-1)%5]) ^ bool(p[(v%5+1)%5]))}

# For X=a xor mask_a, Y=b xor mask_b, Z=c xor mask_c, derive
# output X xor ((~Y)&Z) xor mask_out exactly. Each term costs 2 or3
# RV64I instructions; complementary mixed inputs use De Morgan.
NEG_CACHE = {}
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
        if neg in NEG_CACHE:
            emit(f'{"or" if k else "and"} {dst}, {other}, {NEG_CACHE[neg]}')
        else:
            emit(f'xori {dst}, {neg}, -1')
            emit(f'{"or" if k else "and"} {dst}, {other}, {dst}')
    return flip

def chi(mask):
    global NEG_CACHE
    t = [HOMES[0], HOMES[1], HOMES[2]]
    for y in range(5):
        b = []
        parked = []
        free = [HOMES[3], SCR]
        for j in range(5):
            loc = LOC[y*5+j]
            if isinstance(loc,int):
                reg = free.pop(0)
                emit(f'ld {reg}, {loc}(sp)')
                parked.append((reg,loc))
            else:reg=loc
            b.append(reg)
        NEG_CACHE={}
        if mask:
            negs=set()
            for j in range(5):
                m1=int((y*5+(j+1)%5) in mask);m2=int((y*5+(j+2)%5) in mask)
                k=int((y*5+j) in mask)^int((y*5+j) in COMPLEMENT)
                if m1==m2:negs.add(b[(j+1)%5] if ((not bool(m1))^bool(k)) else b[(j+2)%5])
            assert len(negs)==1
            neg=negs.pop();NEG_CACHE[neg]=HOMES[3]
            emit(f'xori {HOMES[3]}, {neg}, -1')
        pending = []
        for j in range(5):
            dst = t[j] if j<3 else t[2]
            a,b1,b2 = [b[(j+d)%5] for d in range(3)]
            flip = term(dst,b1,b2,int((y*5+(j+1)%5) in mask),int((y*5+(j+2)%5) in mask),int((y*5+j) in mask)^int((y*5+j) in COMPLEMENT))
            if j>=2:
                if flip and a in NEG_CACHE:
                    emit(f'xor {a}, {NEG_CACHE[a]}, {dst}')
                else:
                    emit(f'xor {a}, {a}, {dst}')
                    if flip: emit(f'xori {a}, {a}, -1')
            else:
                pending.append((a,dst,flip))
        for a,dst,flip in pending:
            if flip and a in NEG_CACHE:
                emit(f'xor {a}, {NEG_CACHE[a]}, {dst}')
            else:
                emit(f'xor {a}, {a}, {dst}')
                if flip: emit(f'xori {a}, {a}, -1')
        for reg,loc in parked:emit(f'sd {reg}, {loc}(sp)')

def iota(rnd):
    emit(f'ldrc {HOMES[0]}, {rnd}')
    loc=LOC[0]
    assert isinstance(loc,str)
    emit(f'xor {loc}, {loc}, {HOMES[0]}')

# ---- round 0
def round0():
    global ROT_SCR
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
    ROT_SCR=HOMES[2]
    global LOC
    after={}
    mask=after_linear(COMPLEMENT)
    for x in range(5):
        dh=dmap[x]
        ordered=sorted(range(x,25,5),key=lambda v:inv[v] in mask)
        neg=False
        for v in ordered:
            if inv[v] in mask and not neg:
                emit(f'xori {dh}, {dh}, -1');neg=True
            reg=LOC[v];amt=(64-rot_of(v))%64
            if v>=4:
                if amt:emit(f'rori {reg}, {dh}, {amt}')
                else:emit(f'mv {reg}, {dh}')
            else:
                emit(f'xor {reg}, {reg}, {dh}')
                if amt:emit(f'rori {reg}, {reg}, {amt}')
            after[inv[v]]=reg
    LOC=after
    chi(mask)
    iota(0)

round0()
check(0, state)
state = ref_round(state, 0)

# ---- rounds 1..23; 25 lanes in registers, C1 spill only.
for rnd in range(1, 24):
    for x in range(5):
        h=HOMES[x]
        emit(f'xor {h}, {LOC[x]}, {LOC[x+5]}')
        for y in range(2,5):emit(f'xor {h}, {h}, {LOC[x+5*y]}')
    old_loc=LOC.copy()
    ROT_SCR=SCR
    # Raw C1 is needed after its register becomes D0. Release each C
    # after its second use; each finished D is consumed at once.
    emit(f'sd {HOMES[1]}, 1024(x0)')
    steps=[(0,1,1,4),(3,1,4,2),(1,4,2,0),(4,2,0,3),(2,0,3,None)]
    for col,dst_idx,rot_idx,raw_idx in steps:
        dst=HOMES[dst_idx]; source=HOMES[rot_idx]
        emit(f'rori {dst}, {source}, 63')
        if raw_idx is None:
            emit(f'ld {HOMES[2]}, 1024(x0)')
            raw=HOMES[2]
        else:raw=HOMES[raw_idx]
        emit(f'xor {dst}, {dst}, {raw}')
        for y in range(5):
            lane=col+5*y; reg=old_loc[lane]
            emit(f'xor {reg}, {reg}, {dst}')
            amt=(64-rot_of(lane))%64
            if amt:emit(f'rori {reg}, {reg}, {amt}')
    LOC={inv[v]:old_loc[v] for v in range(25)}
    chi(after_linear(COMPLEMENT))
    iota(rnd)
    check(rnd,state)
    state=ref_round(state,rnd)

# ---- epilogue: one ECALL for every LE64 lane; invert directly into a0.
for lane,loc in list(LOC.items()):
    if loc in ['x11','x17']:
        reg=HOMES[['x11','x17'].index(loc)]
        emit(f'mv {reg}, {loc}')
        LOC[lane]=reg
emit('li x11, 8');emit('li x17, 3')
for lane in range(25):
    loc=LOC[lane]
    if lane in COMPLEMENT:emit(f'xori x10, {loc}, -1')
    elif loc!='x10':emit(f'mv x10, {loc}')
    emit('ecall')
emit('li x17, 93');emit('li x10, 0');emit('ecall')

exp_out = b''.join((v & MASK).to_bytes(8, 'little') for v in state)
assert bytes(sim.out) == exp_out, 'output mismatch'
print(f'VERIFIED: {sim.ops} logical emission steps (native retirement required), {len(lines)} asm lines', file=sys.stderr)

# ---- emit Rust source
rc_quads = '\n'.join(
    '    ".quad {:#x}, {:#x}, {:#x}, {:#x}",'.format(RC[i], RC[i + 1], RC[i + 2], RC[i + 3])
    for i in range(0, 24, 4))
asm_lines = []
for ln in lines:
    op = ln.strip().strip(',').strip('\"')
    if op == 'base_rc':
        asm_lines.append('    "lui x2, %hi(.Lkrc_tab)",')
    elif op.startswith('ldrc'):
        parts = op.replace(',', ' ').split()
        reg, n = parts[1], parts[2]
        off = 8 * int(n)
        suffix = f'+{off}' if off else ''
        asm_lines.append(f'    \"li {reg}, {RC[int(n)]:#x}\",')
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
body = '\n'.join(ln.strip().strip(',').strip(chr(34)) for ln in asm_lines)
src_rs = """//! All 24 Keccak-f[1600] rounds from four LE64 seed words followed by zero lanes.
//! Emits all 25 lanes as LE64. Strict RV64I; no initialized data.
//! 25 lanes stay in registers, including x2/x17 after the input ecalls.
//! Theta spills C1 to zero-initialized RAM at1024 while it consumes D0,D3,D1,D4,D2.
//! Pi changes the compile-time lane map. Chi caches its one negated input per row.
//! The six-lane complement mask is removed before the 200-byte public output.
//! Generated by artifacts/verify-growth-d/keccak/gen-keccak-d.py, with per-round simulation.
#![no_std]
#![no_main]
use core::arch::global_asm;
global_asm!(r#"
.option norvc
.section .text._start,\"ax\",@progbits
.globl _start
_start:
BODY
"#);
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
"""
src_rs = src_rs.replace('BODY', body)
open(OUT, 'w').write(src_rs)
print(f'wrote {OUT}', file=sys.stderr)
