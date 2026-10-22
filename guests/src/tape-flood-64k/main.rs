// tape-flood-64k: emit 65536 bytes of seed-derived data (8192 x LE64
// words) via ECALL-3 — the EXPECTED-CEILING shape on the output-length
// axis (lq = 16). NOT built into guests/ by default and NOT part of any
// green battery: the WPJ G block is 2^(log_t+3+lq) bits (>= 8 GiB at the
// natural 2^17 pad), which OOMs this host's 16 GiB cgroup — the declared
// gap `tape-output-length-ceiling` (gaps.json, owned by the scale-memory
// program's routing-argument redesign). Source committed as the exact
// reproducer shape for that work; build on demand with EXTRA_GUESTS.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let w = read_seed_words();
    // 8192 words x 8 bytes = 65536 bytes: xorshift stream, byte-exact by
    // construction (emit word by word).
    let mut x = w[0] ^ 0x9e3779b97f4a7c15;
    let mut i = 0u64;
    while i < 8192 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        emit_le64(x);
        i += 1;
    }
    exit0()
}
