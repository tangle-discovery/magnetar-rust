// Exact two-level SHA256 Merkle construction; digests stay in FIPS word order.
#![no_std]
#![no_main]

#[path = "../../../guests/src/common/mod.rs"]
mod common;
mod word_sha;

use common::{emit_le, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let input = read_seed_words();
    let mut seed = [0u32; 8];
    for i in 0..4 {
        seed[2*i] = (input[i] as u32).swap_bytes();
        seed[2*i+1] = ((input[i] >> 32) as u32).swap_bytes();
    }
    let prefix = word_sha::seed_prefix(seed);
    let mut h = word_sha::seed_hash::<0x80000000,256>(seed, prefix);
    for i in 0..2 {
        let s = if i == 0 {
            word_sha::seed_hash::<0x00800000,264>(seed, prefix)
        } else {
            word_sha::seed_hash::<0x01800000,264>(seed, prefix)
        };
        h = if input[0] >> i & 1 != 0 {
            word_sha::parent(s, h)
        } else {
            word_sha::parent(h, s)
        };
    }
    for w in h {
        emit_le(w.swap_bytes() as u64, 4);
    }
    exit0()
}
