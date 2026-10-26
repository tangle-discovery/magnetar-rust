// a_rom=4 probe: input-dependent, ~12 micro rows
#![no_std]
#![no_main]
#[path = "../common/mod.rs"]
mod common;
use common::{emit_le64, exit0};
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let w = common::read_word(0);
    let v = w ^ (w >> 7);
    emit_le64(v);
    exit0()
}
