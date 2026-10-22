// tapeflood-scale: ruler-v6 battery OUTPUT-HEAVY shape (NOT one of the 15
// manifest guests; lives under guests/scale/ only). Emits OUT_WORDS
// seed-derived xorshift LE64 words (the tape-flood stream, 8 B per
// ECALL-3) — the output-length axis the hidden ruler's disclosed 2^14
// draw-3 crash drove (out_len > 4096 B => tape lq > 12 panicked
// PubTab::Small; fixed 2026-10-22, commit 3a277f0) — then spins a
// calibrated ALU loop so retired lands inside (2^(K-1), 2^K].
//
// SCALE_ITERS (spin rounds) and SCALE_OUT_WORDS (emitted words) are both
// BUILD-TIME constants (env at rustc time), so trace length and output
// length are input-independent; guests/scale/build.sh calibrates ITERS
// per class at the class's OUT_WORDS (12 -> 4 KiB, 14 -> 8 KiB,
// 16 -> 16 KiB). The spin folds into the final emission, so no round is
// dead-code-eliminated and retired = c0 + c1*ITERS holds at every
// calibrated point. No multiply/divide (plain RV64I).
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
pub const OUT_WORDS: u64 = parse_iters(env!("SCALE_OUT_WORDS"));

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let w = read_seed_words();
    // the flood: OUT_WORDS x 8 B of seed-derived output (tape lq axis)
    let mut x = w[0] ^ 0x9e3779b97f4a7c15;
    let mut i = 0u64;
    while i < OUT_WORDS {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        emit_le64(x);
        i += 1;
    }
    // calibrated output-independent spin (checksum-emitted, never DCE'd)
    let mut acc = x ^ (OUT_WORDS << 40) ^ 0xd1b54a32d192ed03;
    let mut r = 0u64;
    while r < ITERS {
        acc ^= acc << 13;
        acc ^= acc >> 7;
        acc ^= r;
        r += 1;
    }
    emit_le64(acc ^ r ^ (ITERS << 32));
    exit0()
}
