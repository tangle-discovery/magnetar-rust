// tape-flood: emit 5000 bytes of seed-derived data (625 x LE64 words) via
// ECALL-3. NOT a manifest workload — the output-length regression guest:
// drives the tape argument's lq past PUBTAB_SMALL_MAX (l2 = 8192), the
// exact shape of the hidden ruler's disclosed 2^14 output-heavy crash
// (2026-10-22). Prove+verify must stay green.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut w = read_seed_words();
    // 625 words x 8 bytes = 5000 bytes: xorshift stream, byte-exact by
    // construction (emit word by word).
    let mut x = w[0] ^ 0x9e3779b97f4a7c15;
    let mut i = 0u64;
    while i < 2048 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        emit_le64(x);
        i += 1;
    }
    exit0()
}
