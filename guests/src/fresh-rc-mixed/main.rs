// fresh-rc-mixed: FRESH-ELF battery guest (rustc-built). Sixteen seed-derived
// u64 values pass through a fixed 60-pass brick-sort network (compares+swaps
// only — no M), then all sixteen are emitted. Branch/store-heavy.
// Model: guests/tools/fresh_models.py model_fresh_rc_mixed.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let mut v: [u64; 16] = [0; 16];
    let mut i = 0usize;
    while i < 16 {
        let base = [a, b, c, d][i & 3];
        let k = (i >> 2) as u64;
        v[i] = base
            .rotate_left((i as u32) * 3 + k as u32 & 7)
            .wrapping_add(k.wrapping_add(i as u64).rotate_left(9));
        i += 1;
    }
    let mut p = 0usize;
    while p < 60 {
        let mut j = 0usize;
        while j < 15 {
            if ((j + p) & 1) == 0 {
                let (x, y) = (v[j], v[j + 1]);
                if x > y {
                    v[j] = y;
                    v[j + 1] = x;
                }
            }
            j += 1;
        }
        p += 1;
    }
    let mut acc = 0u64;
    i = 0;
    while i < 16 {
        emit_le64(v[i]);
        acc ^= v[i].wrapping_add(i as u64).rotate_left(i as u32 & 15);
        i += 1;
    }
    emit_le64(acc ^ a ^ d);
    exit0()
}
