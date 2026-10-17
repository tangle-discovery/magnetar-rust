// fibonacci: start (x,y)=(b,c); repeat (x,y)=(y,x+y) exactly 16+(a&31) times.
// Emit LE64(x).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, _d] = read_seed_words();
    let n = 16 + (a & 31);
    let mut x = b;
    let mut y = c;
    let mut i = 0u64;
    while i < n {
        let t = x.wrapping_add(y);
        x = y;
        y = t;
        i += 1;
    }
    emit_le64(x);
    exit0()
}
