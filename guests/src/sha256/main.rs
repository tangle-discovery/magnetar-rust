// sha256: emit SHA256(seed) as 32 bytes. Correctness is enforced by the
// build-time workload tests (guests/tests/workloads.rs) against an
// independent FIPS 180-4 implementation and public vectors; the in-guest
// self-test was removed to fit the release-check cycle budget.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_bytes, exit0, read_seed_words, sha256};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut seed = [0u8; 32];
    let words = read_seed_words();
    let mut k = 0usize;
    while k < 4 {
        let w = words[k];
        seed[k * 8] = w as u8;
        seed[k * 8 + 1] = (w >> 8) as u8;
        seed[k * 8 + 2] = (w >> 16) as u8;
        seed[k * 8 + 3] = (w >> 24) as u8;
        seed[k * 8 + 4] = (w >> 32) as u8;
        seed[k * 8 + 5] = (w >> 40) as u8;
        seed[k * 8 + 6] = (w >> 48) as u8;
        seed[k * 8 + 7] = (w >> 56) as u8;
        k += 1;
    }
    let mut digest = [0u8; 32];
    sha256(&seed, &mut digest);
    emit_bytes(&digest);
    exit0()
}
