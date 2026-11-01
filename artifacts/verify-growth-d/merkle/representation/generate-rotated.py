#!/usr/bin/env python3
"""Rotated partial-repeat representation for big-sigma XOR DAGs.

Only FIPS constants are generated. Runtime message/state words stay runtime.
No custom ISA, CSR, hidden ecall, or seed-dependent precomputation is used.
"""
from pathlib import Path
import argparse
import re

ap = argparse.ArgumentParser()
ap.add_argument('--duplicate-schedule', action='store_true')
ap.add_argument('--seed-registers', action='store_true')
args = ap.parse_args()
args.duplicate_schedule = True
args.seed_registers = True
HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'candidate-src'
OUT = HERE / 'rotated-dag'
OUT.mkdir(exist_ok=True)
text = (BASE / 'words.rs').read_text()
k = [int(v, 16) for v in re.search(r'static K: \[u32;128\] = \[(.*?)\];', text, re.S)[1].split(',')]
iv = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
W = [f'x{i}' for i in [5,6,7,8,9,11,12,13,14,15,16,17,18,19,20,21]]
S = [f'x{i}' for i in range(22,30)]
asm = []
def emit(s):
    asm.extend(s.splitlines())
def sigma(out, src, shifts, small=False):
    if small:
        # Preserve the incumbent message representation and its five-op sigma.
        emit(f'srli {out}, {src}, {shifts[0]}\nsrli x4, {src}, {shifts[1]}\nxor {out}, {out}, x4')
        emit(f'srliw x4, {src}, {shifts[2]}\nxor {out}, {out}, x4')
    else:
        # Y has ROR_r(X) in bits0..31 and enough repeated bits above it.
        # Since max(shifts)<=31, the possibly sign-filled top r bits are
        # never consumed. Keeping the first rotate as Y removes one shift.
        r = shifts[0]
        emit(f'slli x3, {src}, {32-r}\nsrliw x4, {src}, {r}\nor x3, x3, x4')
        emit(f'srli {out}, x3, {shifts[1]-r}\nxor {out}, {out}, x3')
        emit(f'srli x4, x3, {shifts[2]-r}\nxor {out}, {out}, x4')

emit('.option push\n.option norvc\n.option norelax\n.section .text.merkle_pair_registers,"ax",@progbits\n.balign 4\n.global merkle_pair_registers\n.type merkle_pair_registers,@function\nmerkle_pair_registers:')
# Preserve ABI callee-saved registers and ra; gp/tp are also restored.
saved = [1,3,4,8,9]+list(range(18,28))
emit('addi sp, sp, -160')
for i,r in enumerate(saved): emit(f'sd x{r}, {i*8}(sp)')
emit('sd a0, 120(sp)')
emit('addi x30, a1, 0')
for i,r in enumerate(W):
    emit(f'lw {r}, {4*i}(x30)')
    if args.duplicate_schedule:
        emit(f'slli x3, {r}, 32\nsrli x4, x3, 32\nor {r}, x3, x4')
for r,v in zip(S,iv): emit(f'li {r}, 0x{v:08x}\naddiw {r}, {r}, 0')
state = S[:]
for t in range(64):
    emit(f'# round {t}')
    if t>=16:
        q,x,y,j=t%16,(t-15)%16,(t-2)%16,(t-7)%16
        sigma('x1', W[x], [7,18,3], True)
        emit(f'addw {W[q]}, {W[q]}, x1')
        sigma('x1', W[y], [17,19,10], True)
        emit(f'addw {W[q]}, {W[q]}, x1\naddw {W[q]}, {W[q]}, {W[j]}')
        if args.duplicate_schedule:
            emit(f'slli x3, {W[q]}, 32\nsrli x4, x3, 32\nor {W[q]}, x3, x4')
    a,b,c,d,e,f,g,h=state
    sigma('x1', e, [6,11,25])
    emit(f'xor x3, {f}, {g}\nand x3, x3, {e}\nxor x3, x3, {g}\naddw x1, x1, x3\naddw x1, x1, {h}')
    emit(f'lw x3, {256+4*t}(x0)\naddw x1, x1, x3\naddw x1, x1, {W[t%16]}\naddw {d}, {d}, x1')
    sigma('x30', a, [2,13,22])
    emit(f'xor x3, {a}, {b}\nand x4, {a}, {b}\nand x3, x3, {c}\nxor x3, x3, x4\naddw x30, x30, x3\naddw {h}, x1, x30')
    state=[h,a,b,c,d,e,f,g]
# First block feed-forward becomes the second block's initial state. Retain
# that state in the now-dead schedule registers for the final feed-forward.
for i,(r,v) in enumerate(zip(state,iv)):
    emit(f'li x1, 0x{v:08x}\naddw {r}, {r}, x1\naddi {W[i]}, {r}, 0')
emit('addi x31, x0, 512\naddi x15, x0, 768\n.Lmerkle_padding_loop:')
# Eight rounds return the register permutation to its starting order. The
# table's second half is K[t]+Wpadding[t] for the standard 512-bit length.
for t in range(8):
    a,b,c,d,e,f,g,h=state
    sigma('x1', e, [6,11,25])
    emit(f'xor x3, {f}, {g}\nand x3, x3, {e}\nxor x3, x3, {g}\naddw x1, x1, x3\naddw x1, x1, {h}')
    emit(f'lw x3, {4*t}(x31)\naddw x1, x1, x3\naddw {d}, {d}, x1')
    sigma('x30', a, [2,13,22])
    emit(f'xor x3, {a}, {b}\nand x4, {a}, {b}\nand x3, x3, {c}\nxor x3, x3, x4\naddw x30, x30, x3\naddw {h}, x1, x30')
    state=[h,a,b,c,d,e,f,g]
emit('addi x31, x31, 32\nbne x31, x15, .Lmerkle_padding_loop\nld a0, 120(sp)')
for i,r in enumerate(state):
    emit(f'addw x1, {r}, {W[i]}\nsw x1, {4*i}(a0)')
for i,r in enumerate(saved): emit(f'ld x{r}, {i*8}(sp)')
emit('addi sp, sp, 160\nret\n.size merkle_pair_registers, .-merkle_pair_registers\n.option pop')
if args.seed_registers:
    emit('.option push\n.option norvc\n.option norelax\n.section .text.merkle_seed_registers,"ax",@progbits\n.balign 4\n.global merkle_seed_registers\n.type merkle_seed_registers,@function\nmerkle_seed_registers:')
    emit('addi sp, sp, -160')
    for i,r in enumerate(saved): emit(f'sd x{r}, {i*8}(sp)')
    emit('sd a0, 120(sp)\nsd a3, 128(sp)\nsd a4, 136(sp)')
    for i,r in enumerate(S): emit(f'lw {r}, {4*i}(a2)')
    emit('addi x30, a1, 0')
    for i,r in enumerate(W):
        if i < 8: emit(f'lw {r}, {4*i}(x30)')
        elif i in (8,15): emit(f'lw {r}, {128 if i==8 else 136}(sp)')
        else: emit(f'addi {r}, x0, 0')
        if args.duplicate_schedule and (i<9 or i==15):
            emit(f'slli x3, {r}, 32\nsrli x4, x3, 32\nor {r}, x3, x4')
    zero = set(range(9,15))
    state = S[:]
    for t in range(8,64):
        emit(f'# seed round {t}')
        if t>=16:
            q,x,y,j=t%16,(t-15)%16,(t-2)%16,(t-7)%16
            initialized = q not in zero
            for term,shifts in [(x,[7,18,3]),(j,None),(y,[17,19,10])]:
                if term in zero: continue
                if shifts:
                    sigma('x1', W[term], shifts, True)
                    operand='x1'
                else: operand=W[term]
                if initialized: emit(f'addw {W[q]}, {W[q]}, {operand}')
                else: emit(f'addi {W[q]}, {operand}, 0')
                initialized=True
            assert initialized
            zero.discard(q)
            if args.duplicate_schedule:
                emit(f'slli x3, {W[q]}, 32\nsrli x4, x3, 32\nor {W[q]}, x3, x4')
        a,b,c,d,e,f,g,h=state
        sigma('x1', e, [6,11,25])
        emit(f'xor x3, {f}, {g}\nand x3, x3, {e}\nxor x3, x3, {g}\naddw x1, x1, x3\naddw x1, x1, {h}')
        emit(f'lw x3, {256+4*t}(x0)\naddw x1, x1, x3')
        if t%16 not in zero: emit(f'addw x1, x1, {W[t%16]}')
        emit(f'addw {d}, {d}, x1')
        sigma('x30', a, [2,13,22])
        emit(f'xor x3, {a}, {b}\nand x4, {a}, {b}\nand x3, x3, {c}\nxor x3, x3, x4\naddw x30, x30, x3\naddw {h}, x1, x30')
        state=[h,a,b,c,d,e,f,g]
    emit('ld a0, 120(sp)')
    for i,(r,v) in enumerate(zip(state,iv)):
        emit(f'li x1, 0x{v:08x}\naddw x1, {r}, x1\nsw x1, {4*i}(a0)')
    for i,r in enumerate(saved): emit(f'ld x{r}, {i*8}(sp)')
    emit('addi sp, sp, 160\nret\n.size merkle_seed_registers, .-merkle_seed_registers\n.option pop')
(OUT/'pair.S').write_text('\n'.join(asm)+'\n')
start=text.index('#[inline(never)]\npub fn compress_pair(')
end=text.index('#[inline(never)]\npub fn compress_padding(',start)
text=text[:start]+'''core::arch::global_asm!(include_str!("pair.S"));
extern "C" { fn merkle_pair_registers(out: *mut u32, message: *const u32); }
#[inline(never)]
pub fn compress_pair(m: &[u32;16]) -> [u32;8] {
    let mut out = [0u32;8];
    unsafe { merkle_pair_registers(out.as_mut_ptr(),m.as_ptr()); }
    out
}
'''+text[end:]
if args.seed_registers:
    start=text.index('#[inline(never)]\npub fn hash_seed(')
    end=text.index('core::arch::global_asm!',start)
    text=text[:start]+'''extern "C" { fn merkle_seed_registers(out: *mut u32, seed: *const u32, prefix: *const u32, word8: u32, bitlen: u32); }
#[inline(never)]
pub fn hash_seed(seed: &[u32;8], prefix: &[u32;8], word8: u32, bitlen: u32) -> [u32;8] {
    let mut out = [0u32;8];
    unsafe { merkle_seed_registers(out.as_mut_ptr(),seed.as_ptr(),prefix.as_ptr(),word8,bitlen); }
    out
}
'''+text[end:]
(OUT/'words.rs').write_text(text)
(OUT/'main.rs').write_text((BASE/'main.rs').read_text().replace('../../../../guests/', '../../../../../guests/').replace('        words::compress_padding(&mut state);', '        // compress_pair includes the full mandatory padding block.'))
print(OUT)
