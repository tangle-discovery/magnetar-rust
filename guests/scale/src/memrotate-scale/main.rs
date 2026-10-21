// memrotate-scale: ruler-v6 battery guest (NOT one of the 15 manifest
// guests; lives under guests/scale/ only). The LOAD/STORE-loop shape: each
// round swaps a 64-word u64 buffer pair word-by-word with a per-round xor
// tweak (2 loads + 2 stores per word). The swap makes every round live
// (data shuttles between SRC and DST), so no trip count is dead-code-
// eliminated the way stream-copy-scale's idempotent rounds collapse at
// small iteration counts — retired = c0 + c1*SCALE_ITERS holds at every
// calibrated point. SCALE_ITERS is a BUILD-TIME constant (env at rustc
// time), so the trace length is input-independent; calibrated by
// guests/scale/build.sh so retired lands inside (2^(K-1), 2^K].
// No multiply/divide (plain RV64I).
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

static mut SRC: [u64; WORDS] = [0; WORDS];
static mut DST: [u64; WORDS] = [0; WORDS];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, _b, _c, _d] = read_seed_words();
    unsafe {
        // deterministic fill of SRC from the seed (same taps as stream-copy)
        let mut x = a | 1;
        let mut i = 0usize;
        while i < WORDS {
            x ^= x << 7;
            x ^= x >> 9;
            SRC[i] = x;
            i += 1;
        }
        // ITERS rounds of swapping the buffer pair with a round tweak
        let mut r = 0u64;
        while r < ITERS {
            let mut j = 0usize;
            while j < WORDS {
                let s = SRC[j];
                let d = DST[j];
                SRC[j] = d ^ r;
                DST[j] = s ^ (r >> 3);
                j += 1;
            }
            r += 1;
        }
        // fold both buffers to a checksum
        let mut acc = (ITERS << 32) ^ r;
        let mut k = 0usize;
        while k < WORDS {
            acc ^= SRC[k] ^ DST[k];
            k += 1;
        }
        emit_le64(acc);
    }
    exit0()
}
