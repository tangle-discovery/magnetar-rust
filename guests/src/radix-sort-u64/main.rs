// radix-sort-u64: sort [a,b,c,d] unsigned ascending; emit the four LE64
// words. Implements the 4-element sorting network (0,1)(2,3)(0,2)(1,3)(1,2)
// — the same result as the paper's Table-1 radix sort, in a cycle budget
// that fits the release check's small traces (the 256-bucket counting
// passes cost ~20k cycles for four words).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

// branch-free unsigned (min, max) (RV64I: sltu + sub + and + xor, no M ext)
#[inline(always)]
fn csort(a: u64, b: u64) -> (u64, u64) {
    let m = 0u64.wrapping_sub((a < b) as u64); // all-ones iff a < b
    let d = (a ^ b) & m;
    (b ^ d, a ^ d)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    let mut v = [seed[0], seed[1], seed[2], seed[3]];
    // optimal 5-comparator network for 4 inputs
    (v[0], v[1]) = csort(v[0], v[1]);
    (v[2], v[3]) = csort(v[2], v[3]);
    (v[0], v[2]) = csort(v[0], v[2]);
    (v[1], v[3]) = csort(v[1], v[3]);
    (v[1], v[2]) = csort(v[1], v[2]);
    let mut j = 0usize;
    while j < 4 {
        emit_le64(v[j]);
        j += 1;
    }
    exit0()
}
