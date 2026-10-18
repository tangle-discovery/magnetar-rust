// sha256: emit SHA256(seed) as 32 bytes. Correctness is enforced by the
// build-time workload tests (guests/tests/workloads.rs) against an
// independent FIPS 180-4 implementation and public vectors.
//
// Words-native pipeline (s4/guest-perf 2026-10-18): the four LE seed
// limbs become eight BE message words via rev8 (no byte-wise seed
// assembly), one words-native compression, digest emitted as four
// packed+reversed LE64 words (4 ecalls).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

#[path = "../common/sha256_words.rs"]
mod sha256_words;

use common::{exit0, read_seed_words};
use sha256_words::{emit_digest, hash32, seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let words = read_seed_words();
    let w8 = seed_words(&words);
    let h = hash32(&w8);
    emit_digest(&h);
    exit0()
}
