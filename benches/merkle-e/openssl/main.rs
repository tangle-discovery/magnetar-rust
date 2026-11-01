// sha256-merkle-path: h=SHA256(seed); for i=0,1: s=SHA256(seed||byte(i));
// h = SHA256(s||h) if bit i of a is 1 else SHA256(h||s). Emit h (32 bytes).
#![no_std]
#![no_main]

#[path = "../../../guests/src/common/mod.rs"]
mod common;

use common::{emit_bytes, exit0, read_seed_words};
use hash::sha256;
core::arch::global_asm!(".option norvc\n.option norelax\n", include_str!("sha256.S"));
mod hash;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let words = read_seed_words();
    let a = words[0];
    let mut seed = [0u8; 32];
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

    let mut h = [0u8; 32];
    sha256(&seed, &mut h);
    let mut i = 0u8;
    while i < 2 {
        let mut m = [0u8; 33];
        let mut k2 = 0usize;
        while k2 < 32 {
            m[k2] = seed[k2];
            k2 += 1;
        }
        m[32] = i;
        let mut s = [0u8; 32];
        sha256(&m, &mut s);
        let mut pair = [0u8; 64];
        if (a >> i) & 1 == 1 {
            let mut j = 0usize;
            while j < 32 {
                pair[j] = s[j];
                pair[32 + j] = h[j];
                j += 1;
            }
        } else {
            let mut j2 = 0usize;
            while j2 < 32 {
                pair[j2] = h[j2];
                pair[32 + j2] = s[j2];
                j2 += 1;
            }
        }
        sha256(&pair, &mut h);
        i += 1;
    }
    emit_bytes(&h);
    exit0()
}
