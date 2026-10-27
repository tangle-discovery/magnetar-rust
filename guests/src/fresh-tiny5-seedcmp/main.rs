// tiny guest n=2
#![no_std]
#![no_main]
#[path = "../common/mod.rs"]
mod common;
use common::{exit0, read_seed_words};
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, _b, _c, _d] = read_seed_words();
    let mut x = a;
    if x == 0xDEADBEEF {
        exit0()
    }
    exit0()
}
