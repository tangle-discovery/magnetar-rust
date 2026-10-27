// empty-output guest: halts immediately emitting nothing
#![no_std]
#![no_main]
#[path = "../common/mod.rs"]
mod common;
use common::exit0;
#[no_mangle]
pub extern "C" fn _start() -> ! {
    exit0()
}
