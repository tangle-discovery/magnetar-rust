// fresh-ar5: input-dependent guest sized to the a_rom=5 bin (rows 17..32).
// Three input words folded with xor/shift and emitted.
// Model: guests/tools/small_arom_models.py model_ar5.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_word};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let a = read_word(0);
    let b = read_word(8) ^ (a >> 3);
    let c = read_word(16) ^ (b >> 5);
    emit_le64(a ^ b ^ c);
    exit0()
}
