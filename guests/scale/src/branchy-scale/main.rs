// branchy-scale: ruler-v6 battery guest (NOT one of the 15 manifest
// guests; lives under guests/scale/ only). The BRANCH-heavy shape: per
// table element TWO data-dependent conditional branches whose arms are
// single ALU ops on static accumulators (memory side effects), so the
// branch cannot be if-converted away and stays a real BEQ/BNE. Retired
// count is input-independent up to a tiny bounded skew (measured 3544-3562
// at e12 across extreme seeds, ~0.3%), so the battery re-asserts the
// (2^(K-1), 2^K] bucket membership with rvrun on every FRESH input (the
// retired-count rule). SCALE_ITERS rounds over a 64-word seed-derived
// table; trace length is a BUILD-TIME constant (env SCALE_ITERS at rustc
// time), calibrated by guests/scale/build.sh. No multiply/divide (RV64I).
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
const WORDS: usize = 64;

static mut TBL: [u64; WORDS] = [0; WORDS];
static mut SIDE0: u64 = 0;
static mut SIDE1: u64 = 0;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, _b, _c, _d] = read_seed_words();
    unsafe {
        // deterministic fill of TBL from the seed (same taps as stream-copy)
        let mut x = a | 1;
        let mut i = 0usize;
        while i < WORDS {
            x ^= x << 7;
            x ^= x >> 9;
            TBL[i] = x;
            i += 1;
        }
        let mut r = 0u64;
        while r < ITERS {
            let mut j = 0usize;
            while j < WORDS {
                let w = TBL[j] ^ (r ^ (j as u64));
                // two real data-dependent branches per element; each arm is
                // exactly one ALU op on a static (memory-resident) cell
                if (w & 1) != 0 {
                    SIDE0 ^= w >> 5;
                } else {
                    SIDE1 ^= w << 5;
                }
                if (w & 2) != 0 {
                    SIDE1 ^= w >> 7;
                } else {
                    SIDE0 ^= w << 7;
                }
                j += 1;
            }
            r += 1;
        }
        emit_le64(SIDE0 ^ SIDE1 ^ (ITERS << 32));
    }
    exit0()
}
