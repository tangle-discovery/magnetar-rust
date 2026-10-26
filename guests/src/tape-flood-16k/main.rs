// tape-flood-16k: emit 16384 bytes of seed-derived data (2048 x LE64 words)
// via ECALL-3 — the 16 KiB regression guest on the output-length axis
// (lq = 14). Proven green at the 2^16 size class by the root (13m34s,
// proof 1,076,304 B; gaps.json tape-output-length-ceiling); committed here
// so crash-hunt/wide keep exercising the fixed axis end to end.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let w = read_seed_words();
    // 2048 words x 8 bytes = 16384 bytes: xorshift stream, byte-exact by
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
