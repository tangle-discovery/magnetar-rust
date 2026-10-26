// fresh-ar6: input-dependent guest sized to the a_rom=6 bin (rows 33..64).
// All four input words read twice through a shift/xor chain and emitted.
// Model: guests/tools/small_arom_models.py model_ar6.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_word};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let a = read_word(0);
    let b = read_word(8);
    let c = read_word(16);
    let d = read_word(24);
    let mut x = a ^ (b >> 7);
    x = x.wrapping_add(c ^ (d << 3));
    x ^= read_word(0) ^ (read_word(24) >> 11);
    emit_le64(x);
    exit0()
}
