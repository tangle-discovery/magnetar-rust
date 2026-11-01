#!/usr/bin/env python3
"""Test one saved register frame across the three runtime seed hash tails."""
from pathlib import Path
import argparse
import json

HERE = Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument('--out', type=Path, required=True)
ap.add_argument('--source', type=Path, default=HERE / 'split-pair')
ap.add_argument('--direct-output', action='store_true')
ap.add_argument('--corrupt-length', action='store_true')
a = ap.parse_args()
a.out.mkdir(parents=True, exist_ok=False)
source = a.source
main = (source / 'main.rs').read_text()
main = main.replace('let mut h = words::hash_seed(&seed, &prefix, 0x80000000, 256);', 'let hashes = words::hash_seeds(&seed, &prefix);\n    let mut h = hashes[0];')
main = main.replace('let s = words::hash_seed(&seed, &prefix, (i << 24) | 0x00800000, 264);', 'let s = if i == 0 { &hashes[1] } else { &hashes[2] };')
main = main.replace('{ (&s,&h) } else { (&h,&s) }', '{ (s,&h) } else { (&h,s) }')
words = (source / 'words.rs').read_text()
start = words.index('extern "C" { fn merkle_seed_registers')
end = words.index('core::arch::global_asm!', start)
words = words[:start] + '''extern "C" { fn merkle_seed_registers(out: *mut u32, seed: *const u32, prefix: *const u32); }
#[inline(never)]
pub fn hash_seeds(seed: &[u32;8], prefix: &[u32;8]) -> [[u32;8];3] {
    let mut out = [[0u32;8];3];
    unsafe { merkle_seed_registers(out.as_mut_ptr() as *mut u32, seed.as_ptr(), prefix.as_ptr()); }
    out
}
''' + words[end:]
if a.direct_output:
    old = '''#[inline(never)]
pub fn hash_seeds(seed: &[u32;8], prefix: &[u32;8]) -> [[u32;8];3] {
    let mut out = [[0u32;8];3];
    unsafe { merkle_seed_registers(out.as_mut_ptr() as *mut u32, seed.as_ptr(), prefix.as_ptr()); }
    out
}'''
    new = '''#[inline(always)]
pub fn hash_seeds(seed: &[u32;8], prefix: &[u32;8]) -> [[u32;8];3] {
    let mut out = core::mem::MaybeUninit::<[[u32;8];3]>::uninit();
    // The assembly writes all 24 output words before returning.
    unsafe {
        merkle_seed_registers(out.as_mut_ptr() as *mut u32, seed.as_ptr(), prefix.as_ptr());
        out.assume_init()
    }
}'''
    assert old in words
    words = words.replace(old, new)
asm = (source / 'pair.S').read_text()
before, body = asm.split('merkle_seed_registers:\n', 1)
old = 'sd a0, 120(sp)\nsd a3, 128(sp)\nsd a4, 136(sp)'
assert body.count(old) == 1
body = body.replace(old, '''sd a0, 120(sp)
sd a1, 144(sp)
sd a2, 152(sp)
li a3, 0x80000000
sd a3, 128(sp)
addi a4, x0, 256
sd a4, 136(sp)
.Lbatchseed_loop:
ld a1, 144(sp)
ld a2, 152(sp)
lw a3, 128(sp)''')
restore = 'ld x1, 0(sp)'
assert body.count(restore) == 1
body = body.replace(restore, '''ld a3, 128(sp)
li a4, 0x01800000
beq a3, a4, .Lbatchseed_done
addi a0, a0, 32
sd a0, 120(sp)
addi a4, x0, 264
sd a4, 136(sp)
li a4, 0x80000000
beq a3, a4, .Lbatchseed_sibling0
li a3, 0x01800000
jal x0, .Lbatchseed_next
.Lbatchseed_sibling0:
li a3, 0x00800000
.Lbatchseed_next:
sd a3, 128(sp)
jal x0, .Lbatchseed_loop
.Lbatchseed_done:
''' + restore)
if a.corrupt_length:
    body = body.replace('addi a4, x0, 264', 'addi a4, x0, 256')
for name, text in [('main.rs',main),('words.rs',words),('pair.S',before+'merkle_seed_registers:\n'+body)]:
    (a.out/name).write_text(text)
(a.out/'generation.json').write_text(json.dumps({'route':'shared seed-tail register frame','parent':'split-pair','runtime_hashes':3,'output_bytes':96,'fixed_padding':'seed32 + SHA padding, seed33 + SHA padding','direct_output':a.direct_output},indent=2)+'\n')
