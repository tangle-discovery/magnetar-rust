// sha256-scale: paper-scale bench guest (NOT one of the 15 manifest
// guests; lives under guests/scale/ only). Repeated SHA-256 compression
// over a 32-byte block: cur = seed block, and each of the SCALE_ITERS
// iterations compresses cur (a 32-byte message -> exactly one padded
// 64-byte block) into nxt, then chains nxt into cur. Uses the shared
// FIPS-pinned sha256 from guests/src/common (uncompressed RV64I, shifts
// and rotates only). Iteration count is a BUILD-TIME constant (env
// SCALE_ITERS at rustc time) so the trace length is input-independent.
#![no_std]
#![no_main]

#[path = "../../../src/common/mod.rs"]
mod common;

use common::{emit_bytes, exit0, read_seed_words, sha256};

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

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let words = read_seed_words();
    let mut cur = [0u8; 32];
    let mut k = 0usize;
    while k < 4 {
        let w = words[k];
        cur[k * 8] = w as u8;
        cur[k * 8 + 1] = (w >> 8) as u8;
        cur[k * 8 + 2] = (w >> 16) as u8;
        cur[k * 8 + 3] = (w >> 24) as u8;
        cur[k * 8 + 4] = (w >> 32) as u8;
        cur[k * 8 + 5] = (w >> 40) as u8;
        cur[k * 8 + 6] = (w >> 48) as u8;
        cur[k * 8 + 7] = (w >> 56) as u8;
        k += 1;
    }
    let mut nxt = [0u8; 32];
    let mut i = 0u64;
    while i < ITERS {
        sha256(&cur, &mut nxt);
        cur = nxt;
        i += 1;
    }
    emit_bytes(&cur);
    exit0()
}
