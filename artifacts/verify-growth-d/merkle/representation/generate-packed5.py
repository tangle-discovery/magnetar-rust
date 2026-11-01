#!/usr/bin/env python3
"""Packed lane addition using the bit32 carry identity, five RV64I ops."""
from pathlib import Path
import runpy
HERE=Path(__file__).resolve().parent
runpy.run_path(str(HERE/'generate-packed.py'))
BASE=HERE/'packed';OUT=HERE/'packed5';OUT.mkdir(exist_ok=True)
s=(BASE/'words.rs').read_text()
a=s.index('#[inline(always)] fn packed_add(');b=s.index('#[inline(always)] fn packed_rr(',a)
s=s[:a]+'''#[inline(always)] fn packed_add(a:u64,b:u64)->u64 {
    // At bit32, a^b^sum is exactly carry from the low32-bit lane.
    let out:u64;
    unsafe { core::arch::asm!(
        "add {result}, {a}, {b}", "xor {carry}, {a}, {b}",
        "xor {carry}, {carry}, {result}", "and {carry}, {carry}, {mask}",
        "sub {result}, {result}, {carry}",
        a=in(reg)a,b=in(reg)b,mask=in(reg)(1u64<<32),
        carry=out(reg)_,result=out(reg)out, options(pure,nomem,nostack)); }
    out
}
'''+s[b:]
(OUT/'words.rs').write_text(s)
for f in ['main.rs','pair.S']:(OUT/f).write_bytes((BASE/f).read_bytes())
print(OUT)
