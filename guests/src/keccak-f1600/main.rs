//! keccak-f1600: lanes[x+5y] = [a,b,c,d,0,...,0]; apply all 24 rounds of
//! Keccak-f[1600]; emit all 25 lanes LE64. Correctness is enforced by the
//! build-time workload tests (guests/tests/workloads.rs) against an
//! independent FIPS 202 implementation and public vectors. The round is a
//! fully unrolled straight-line block over named lanes (constant rotation
//! amounts const-fold; no memory traffic, no bounds checks, no core::fmt).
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

#[inline(always)]
fn rotl(x: u64, r: u32) -> u64 {
    if r == 0 {
        x
    } else {
        (x << r) | (x >> (64 - r))
    }
}

fn keccak_f1600(st: &mut [u64; 25]) {
    let (mut a0, mut a1, mut a2, mut a3, mut a4) = (st[0], st[1], st[2], st[3], st[4]);
    let (mut a5, mut a6, mut a7, mut a8, mut a9) = (st[5], st[6], st[7], st[8], st[9]);
    let (mut a10, mut a11, mut a12, mut a13, mut a14) = (st[10], st[11], st[12], st[13], st[14]);
    let (mut a15, mut a16, mut a17, mut a18, mut a19) = (st[15], st[16], st[17], st[18], st[19]);
    let (mut a20, mut a21, mut a22, mut a23, mut a24) = (st[20], st[21], st[22], st[23], st[24]);
    let (mut b0, mut b1, mut b2, mut b3, mut b4) = (0u64, 0, 0, 0, 0);
    let (mut b5, mut b6, mut b7, mut b8, mut b9) = (0u64, 0, 0, 0, 0);
    let (mut b10, mut b11, mut b12, mut b13, mut b14) = (0u64, 0, 0, 0, 0);
    let (mut b15, mut b16, mut b17, mut b18, mut b19) = (0u64, 0, 0, 0, 0);
    let (mut b20, mut b21, mut b22, mut b23, mut b24) = (0u64, 0, 0, 0, 0);
    let _ = (&mut b0, &mut b1, &mut b2, &mut b3, &mut b4, &mut b5, &mut b6, &mut b7, &mut b8,
        &mut b9, &mut b10, &mut b11, &mut b12, &mut b13, &mut b14, &mut b15, &mut b16, &mut b17,
        &mut b18, &mut b19, &mut b20, &mut b21, &mut b22, &mut b23, &mut b24);
    macro_rules! round {
        ($r:literal) => {
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        let d0 = c4 ^ rotl(c1, 1);
        let d1 = c0 ^ rotl(c2, 1);
        let d2 = c1 ^ rotl(c3, 1);
        let d3 = c2 ^ rotl(c4, 1);
        let d4 = c3 ^ rotl(c0, 1);
        a0 ^= d0;
        a1 ^= d1;
        a2 ^= d2;
        a3 ^= d3;
        a4 ^= d4;
        a5 ^= d0;
        a6 ^= d1;
        a7 ^= d2;
        a8 ^= d3;
        a9 ^= d4;
        a10 ^= d0;
        a11 ^= d1;
        a12 ^= d2;
        a13 ^= d3;
        a14 ^= d4;
        a15 ^= d0;
        a16 ^= d1;
        a17 ^= d2;
        a18 ^= d3;
        a19 ^= d4;
        a20 ^= d0;
        a21 ^= d1;
        a22 ^= d2;
        a23 ^= d3;
        a24 ^= d4;
        b0 = a0;
        b10 = rotl(a1, 1);
        b20 = rotl(a2, 62);
        b5 = rotl(a3, 28);
        b15 = rotl(a4, 27);
        b16 = rotl(a5, 36);
        b1 = rotl(a6, 44);
        b11 = rotl(a7, 6);
        b21 = rotl(a8, 55);
        b6 = rotl(a9, 20);
        b7 = rotl(a10, 3);
        b17 = rotl(a11, 10);
        b2 = rotl(a12, 43);
        b12 = rotl(a13, 25);
        b22 = rotl(a14, 39);
        b23 = rotl(a15, 41);
        b8 = rotl(a16, 45);
        b18 = rotl(a17, 15);
        b3 = rotl(a18, 21);
        b13 = rotl(a19, 8);
        b14 = rotl(a20, 18);
        b24 = rotl(a21, 2);
        b9 = rotl(a22, 61);
        b19 = rotl(a23, 56);
        b4 = rotl(a24, 14);
        a0 = b0 ^ (!b1 & b2);
        a1 = b1 ^ (!b2 & b3);
        a2 = b2 ^ (!b3 & b4);
        a3 = b3 ^ (!b4 & b0);
        a4 = b4 ^ (!b0 & b1);
        a5 = b5 ^ (!b6 & b7);
        a6 = b6 ^ (!b7 & b8);
        a7 = b7 ^ (!b8 & b9);
        a8 = b8 ^ (!b9 & b5);
        a9 = b9 ^ (!b5 & b6);
        a10 = b10 ^ (!b11 & b12);
        a11 = b11 ^ (!b12 & b13);
        a12 = b12 ^ (!b13 & b14);
        a13 = b13 ^ (!b14 & b10);
        a14 = b14 ^ (!b10 & b11);
        a15 = b15 ^ (!b16 & b17);
        a16 = b16 ^ (!b17 & b18);
        a17 = b17 ^ (!b18 & b19);
        a18 = b18 ^ (!b19 & b15);
        a19 = b19 ^ (!b15 & b16);
        a20 = b20 ^ (!b21 & b22);
        a21 = b21 ^ (!b22 & b23);
        a22 = b22 ^ (!b23 & b24);
        a23 = b23 ^ (!b24 & b20);
        a24 = b24 ^ (!b20 & b21);
            a0 ^= RC[$r];
        };
    }
        round!(0);
        round!(1);
        round!(2);
        round!(3);
        round!(4);
        round!(5);
        round!(6);
        round!(7);
        round!(8);
        round!(9);
        round!(10);
        round!(11);
        round!(12);
        round!(13);
        round!(14);
        round!(15);
        round!(16);
        round!(17);
        round!(18);
        round!(19);
        round!(20);
        round!(21);
        round!(22);
        round!(23);
    *st = [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17,
        a18, a19, a20, a21, a22, a23, a24];
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, dd] = read_seed_words();
    let mut st = [0u64; 25];
    st[0] = a;
    st[1] = b;
    st[2] = c;
    st[3] = dd;
    keccak_f1600(&mut st);
    let mut j = 0usize;
    while j < 25 {
        emit_le64(st[j]);
        j += 1;
    }
    exit0()
}
