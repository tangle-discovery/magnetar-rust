// pointer-chase: next table [a&3,b&3,c&3,d&3]; start at (d>>2)&3, follow it
// 16+((d>>4)&31) times, emit LE64(index).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut NEXT: [u64; 4] = [0; 4];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    unsafe {
        NEXT[0] = a & 3;
        NEXT[1] = b & 3;
        NEXT[2] = c & 3;
        NEXT[3] = d & 3;
        let mut idx = (d >> 2) & 3;
        let n = 16 + ((d >> 4) & 31);
        let mut i = 0u64;
        while i < n {
            idx = NEXT[(idx & 3) as usize];
            i += 1;
        }
        emit_le64(idx);
    }
    exit0()
}
