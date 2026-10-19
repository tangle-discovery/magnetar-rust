// verify-scale: bench-only guest for the verify-polylog program. Burns
// exactly `a` iterations of a minimal ALU xorshift loop (no memory traffic,
// no closed form) so the trace length T = next_pow2(retired) is dialed by
// the seed word; emits LE64(x) as a checksum. Not part of the workload
// battery.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, _b, _c, _d] = read_seed_words();
    let mut x = a | 1;
    let mut i = 0u64;
    while i < a {
        x ^= x << 7;
        x ^= x >> 9;
        i += 1;
    }
    emit_le64(x);
    exit0()
}
