// sha256-merkle-path: h=SHA256(seed); for i=0,1: s=SHA256(seed||byte(i));
// h = SHA256(s||h) if bit i of seed-word-0 is 1 else SHA256(h||s). Emit h.
//
// Words-native pipeline (s4/guest-perf 2026-10-18): every hash input is
// assembled as BE u32 words (the 33-byte messages via an immediate word,
// the 64-byte pair blocks by word-level mux), so the whole path runs on
// the words-native compression with zero byte-wise shuffling: 7 block
// compressions total (1 seed + 2 x (1 sibling + 2 pair blocks)).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

#[path = "../common/sha256_words.rs"]
mod sha256_words;

use common::{exit0, read_seed_words};
use sha256_words::{compress, emit_digest, hash32, hash33, IV};

const PAD2: [u32; 16] = [0x8000_0000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 512];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let words = read_seed_words();
    let w8 = sha256_words::seed_words(&words);
    let a = words[0];

    let mut h = hash32(&w8);
    let mut i = 0u8;
    while i < 2 {
        let s = hash33(&w8, i);
        let mut m = [0u32; 16];
        if (a >> i) & 1 == 1 {
            let mut j = 0;
            while j < 8 {
                m[j] = s[j];
                m[8 + j] = h[j];
                j += 1;
            }
        } else {
            let mut j = 0;
            while j < 8 {
                m[j] = h[j];
                m[8 + j] = s[j];
                j += 1;
            }
        }
        let mut hh = IV;
        compress(&mut hh, &m);
        compress(&mut hh, &PAD2);
        h = hh;
        i += 1;
    }
    emit_digest(&h);
    exit0()
}
