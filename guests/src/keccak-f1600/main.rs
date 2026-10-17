// keccak-f1600: lanes[x+5y] = [a,b,c,d,0,...,0]; apply all 24 rounds of
// Keccak-f[1600]; emit all 25 lanes LE64. Correctness is enforced by the
// build-time workload tests (guests/tests/workloads.rs) against an
// independent FIPS 202 implementation and public vectors; the in-guest
// self-test (two extra permutations) was removed to fit the release-check
// cycle budget, and the state lives in locals so the rounds run from
// registers instead of statics.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

// rho rotation offsets by lane index x+5y
const R: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

// pi destination lane for source lane x+5y: (x', y') = (y, (2x+3y)%5)
const PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

// modular index tables (avoid % and subtract-loops: LLVM rewrites those
// into M-extension division)
const M1: [usize; 5] = [1, 2, 3, 4, 0]; // (x+1)%5
const M2: [usize; 5] = [2, 3, 4, 0, 1]; // (x+2)%5
const M4: [usize; 5] = [4, 0, 1, 2, 3]; // (x+4)%5

#[inline(always)]
fn rotl(x: u64, r: u32) -> u64 {
    // rotate LEFT by r (Keccak rho/theta use left rotation)
    if r == 0 {
        x
    } else {
        (x << r) | (x >> (64 - r))
    }
}

unsafe fn keccak_f1600(a: &mut [u64; 25]) {
    // Fixed-range loops: fully unrolled at opt-level=3, const-folding the
    // index tables so the round runs on registers. Raw-pointer lane access
    // (every index below is in 0..25 by construction, strides are running
    // base offsets only): bounds-check panic paths would pull in core fmt
    // code whose division-by-constant lowering emits M-extension MULHU,
    // and a multiply by 5 would do the same directly.
    let ap = a.as_mut_ptr();
    let mut round = 0usize;
    while round < 24 {
        // theta
        let mut c = [0u64; 5];
        let cp = c.as_mut_ptr();
        for x in 0..5 {
            *cp.add(x) = *ap.add(x) ^ *ap.add(x + 5) ^ *ap.add(x + 10) ^ *ap.add(x + 15)
                ^ *ap.add(x + 20);
        }
        for x in 0..5 {
            let d = *cp.add(M4[x]) ^ rotl(*cp.add(M1[x]), 1);
            let mut ybase = 0usize;
            while ybase < 25 {
                *ap.add(x + ybase) ^= d;
                ybase += 5;
            }
        }
        // rho + pi: B[y + 5*((2x+3y)%5)] = rot(A[x+5y], R[x+5y])
        let mut b = [0u64; 25];
        let bp = b.as_mut_ptr();
        for i in 0..25 {
            *bp.add(PI[i]) = rotl(*ap.add(i), R[i]);
        }
        // chi
        let mut ybase2 = 0usize;
        while ybase2 < 25 {
            for x in 0..5 {
                let i0 = x + ybase2;
                *ap.add(i0) = *bp.add(i0) ^ (!*bp.add(M1[x] + ybase2) & *bp.add(M2[x] + ybase2));
            }
            ybase2 += 5;
        }
        // iota
        *ap.add(0) ^= RC[round];
        round += 1;
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, dd] = read_seed_words();
    let mut st = [0u64; 25];
    st[0] = a;
    st[1] = b;
    st[2] = c;
    st[3] = dd;
    unsafe { keccak_f1600(&mut st) };
    let mut j = 0usize;
    while j < 25 {
        emit_le64(st[j]);
        j += 1;
    }
    exit0()
}
