// stream-copy-scale: paper-scale bench guest (NOT one of the 15 manifest
// guests; lives under guests/scale/ only). Repeatedly streams a 64-word
// u64 buffer from SRC to DST (one load + one store per word, plus the two
// loop counters — the memory-traffic-heavy shape the battery's stream-copy
// uses, scaled up). SRC is filled deterministically from the seed by an
// xorshift64* expansion (no multiply: xorshift64 with the same taps as the
// verify-scale guest). SCALE_ITERS rounds of the full 64-word copy run;
// the trace length is input-independent (BUILD-TIME constant via env
// SCALE_ITERS at rustc time). Emits the XOR checksum of DST.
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
        // deterministic fill of SRC from the seed (same taps as verify-scale)
        let mut x = a | 1;
        let mut i = 0usize;
        while i < WORDS {
            x ^= x << 7;
            x ^= x >> 9;
            SRC[i] = x;
            i += 1;
        }
        // ITERS rounds of streaming the whole buffer across
        let mut r = 0u64;
        while r < ITERS {
            let mut j = 0usize;
            while j < WORDS {
                DST[j] = SRC[j];
                j += 1;
            }
            r += 1;
        }
        // fold the destination to a checksum
        let mut acc = 0u64;
        let mut k = 0usize;
        while k < WORDS {
            acc ^= DST[k];
            k += 1;
        }
        emit_le64(acc);
    }
    exit0()
}
