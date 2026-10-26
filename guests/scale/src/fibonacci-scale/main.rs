// fibonacci-scale: paper-scale bench guest (NOT one of the 15 manifest
// guests; lives under guests/scale/ only). Same execution ABI and build
// recipe as guests/src/fibonacci (uncompressed RV64I, ECALL exit), but the
// iteration count is a BUILD-TIME constant (env SCALE_ITERS at rustc time),
// so the trace length is input-independent: the 32-byte seed only sets the
// starting pair. retired cycles = c0 + c1*SCALE_ITERS with c0/c1 calibrated
// per toolchain by guests/scale/build.sh (rvrun two-point fit) so that
// next_pow2(retired) hits the requested power of two.
#![no_std]
#![no_main]

#[path = "../../../src/common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

/// Compile-time decimal parse of env!("SCALE_ITERS") — no format machinery
/// in no_std, and const so the loop bound folds to an immediate.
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
    let [_a, b, c, _d] = read_seed_words();
    let mut x = b;
    let mut y = c;
    let mut i = 0u64;
    while i < ITERS {
        let t = x.wrapping_add(y);
        x = y;
        y = t;
        i += 1;
    }
    emit_le64(x);
    exit0()
}
