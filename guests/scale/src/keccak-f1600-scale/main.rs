// keccak-f1600-scale: paper-scale bench guest (NOT one of the 15 manifest
// guests; lives under guests/scale/ only). Applies the Keccak-f[1600]
// permutation SCALE_ITERS times to a state seeded from the four input
// words (same cycle-lean round shape as guests/src/keccak-f1600 —
// theta folded into rho-pi, 25 named locals, uncompressed RV64I only)
// and emits the first four lanes. Iteration count is a BUILD-TIME
// constant (env SCALE_ITERS at rustc time) so the trace length is
// input-independent.
#![no_std]
#![no_main]

#[path = "../../../src/common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

const fn parse_iters(s: &str) -> u64 {
    let b = s.as_bytes();
    let mut i = 0;
    let mut v: u64 = 0;
    while i < b.len() {
        let d = match b[i] {
            b'0'..=b'9' => (b[i] - b'0') as u64,
            _ => 0,
        };
        v = v * 10 + d;
        i += 1;
    }
    v
}

pub const ITERS: u64 = parse_iters(env!("SCALE_ITERS"));

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000008088,
    0x8000000080008009,
    0x800000008000000a,
    0x800000008000808b,
    0x800000000000808b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000008080,
    0x800000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000080008080,
    0x0000000080000001,
    0x8000000080008008,
];

#[inline(always)]
fn rotl(x: u64, r: u32) -> u64 {
    if r == 0 {
        x
    } else {
        (x << r) | (x >> (64 - r))
    }
}

/// chi over one row in place: o_j = b_j ^ (!b_{j+1} & b_{j+2}).
#[inline(always)]
fn chi5(b0: u64, b1: u64, b2: u64, b3: u64, b4: u64) -> (u64, u64, u64, u64, u64) {
    let n1 = !b1;
    let n2 = !b2;
    let n3 = !b3;
    let n4 = !b4;
    let n0 = !b0;
    (
        b0 ^ (n1 & b2),
        b1 ^ (n2 & b3),
        b2 ^ (n3 & b4),
        b3 ^ (n4 & b0),
        b4 ^ (n0 & b1),
    )
}

fn keccak_f1600(st: &mut [u64; 25]) {
    let (mut a0, mut a1, mut a2, mut a3, mut a4) = (st[0], st[1], st[2], st[3], st[4]);
    let (mut a5, mut a6, mut a7, mut a8, mut a9) = (st[5], st[6], st[7], st[8], st[9]);
    let (mut a10, mut a11, mut a12, mut a13, mut a14) = (st[10], st[11], st[12], st[13], st[14]);
    let (mut a15, mut a16, mut a17, mut a18, mut a19) = (st[15], st[16], st[17], st[18], st[19]);
    let (mut a20, mut a21, mut a22, mut a23, mut a24) = (st[20], st[21], st[22], st[23], st[24]);
    macro_rules! round {
        ($rc:expr) => {
            // theta: column parities + d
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
            // rho+pi with theta folded in: b_dst = rotl(a_src ^ d, r)
            let b0 = a0 ^ d0;
            let b10 = rotl(a1 ^ d1, 1);
            let b20 = rotl(a2 ^ d2, 62);
            let b5 = rotl(a3 ^ d3, 28);
            let b15 = rotl(a4 ^ d4, 27);
            let b16 = rotl(a5 ^ d0, 36);
            let b1 = rotl(a6 ^ d1, 44);
            let b11 = rotl(a7 ^ d2, 6);
            let b21 = rotl(a8 ^ d3, 55);
            let b6 = rotl(a9 ^ d4, 20);
            let b7 = rotl(a10 ^ d0, 3);
            let b17 = rotl(a11 ^ d1, 10);
            let b2 = rotl(a12 ^ d2, 43);
            let b12 = rotl(a13 ^ d3, 25);
            let b22 = rotl(a14 ^ d4, 39);
            let b23 = rotl(a15 ^ d0, 41);
            let b8 = rotl(a16 ^ d1, 45);
            let b18 = rotl(a17 ^ d2, 15);
            let b3 = rotl(a18 ^ d3, 21);
            let b13 = rotl(a19 ^ d4, 8);
            let b14 = rotl(a20 ^ d0, 18);
            let b24 = rotl(a21 ^ d1, 2);
            let b9 = rotl(a22 ^ d2, 61);
            let b19 = rotl(a23 ^ d3, 56);
            let b4 = rotl(a24 ^ d4, 14);
            // chi + iota
            (a0, a1, a2, a3, a4) = chi5(b0, b1, b2, b3, b4);
            (a5, a6, a7, a8, a9) = chi5(b5, b6, b7, b8, b9);
            (a10, a11, a12, a13, a14) = chi5(b10, b11, b12, b13, b14);
            (a15, a16, a17, a18, a19) = chi5(b15, b16, b17, b18, b19);
            (a20, a21, a22, a23, a24) = chi5(b20, b21, b22, b23, b24);
            a0 ^= $rc;
        };
    }
    round!(RC[0]);
    round!(RC[1]);
    round!(RC[2]);
    round!(RC[3]);
    round!(RC[4]);
    round!(RC[5]);
    round!(RC[6]);
    round!(RC[7]);
    round!(RC[8]);
    round!(RC[9]);
    round!(RC[10]);
    round!(RC[11]);
    round!(RC[12]);
    round!(RC[13]);
    round!(RC[14]);
    round!(RC[15]);
    round!(RC[16]);
    round!(RC[17]);
    round!(RC[18]);
    round!(RC[19]);
    round!(RC[20]);
    round!(RC[21]);
    round!(RC[22]);
    round!(RC[23]);
    *st = [
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
        a20, a21, a22, a23, a24,
    ];
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let mut st = [0u64; 25];
    st[0] = a;
    st[1] = b;
    st[2] = c;
    st[3] = d;
    let mut i = 0u64;
    while i < ITERS {
        keccak_f1600(&mut st);
        i += 1;
    }
    let mut j = 0usize;
    while j < 4 {
        emit_le64(st[j]);
        j += 1;
    }
    exit0()
}
