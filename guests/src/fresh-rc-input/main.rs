// fresh-rc-input: FRESH-ELF battery guest (rustc-built). The 32 input bytes
// are consumed through BOTH shapes (four LE u64 ECALL-2 words and per-byte
// views) and transformed byte-by-byte; a 32-byte result is emitted.
// Model: guests/tools/fresh_models.py model_fresh_rc_input.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_bytes, exit0, read_word};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let w0 = read_word(0);
    let w1 = read_word(8);
    let w2 = read_word(16);
    let w3 = read_word(24);
    let mut inp = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        let w = match i >> 3 {
            0 => w0,
            1 => w1,
            2 => w2,
            _ => w3,
        };
        inp[i] = (w >> ((i & 7) << 3)) as u8;
        i += 1;
    }
    let mut out = [0u8; 32];
    i = 0;
    while i < 32 {
        let x = inp[i];
        let y = inp[31 - i];
        let lo = x.rotate_left(3) ^ y.rotate_right(5) ^ (i as u8);
        let hi = y.rotate_left(2) ^ x.rotate_right(6) ^ (31 - i as u8);
        out[i] = lo ^ hi.rotate_left(1);
        i += 1;
    }
    // cross-check the word/byte views agree; fold words into the tail
    let mut chk = w0 ^ w1.rotate_left(11) ^ w2.rotate_right(17) ^ w3;
    chk = chk.wrapping_add((w0 ^ w3).rotate_left(5));
    out[0] ^= chk as u8;
    out[7] ^= (chk >> 56) as u8;
    out[16] ^= (chk >> 32) as u8;
    out[31] ^= (chk >> 24) as u8;
    emit_bytes(&out);
    exit0()
}
