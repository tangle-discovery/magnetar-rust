// checkfit-loop12: same shape as checkfit-loop14 but sized to halt within
// 2^12 virtual cycles — gives a T=2^12 proof to compare against loop14's
// T=2^14 for the proof-size growth probe.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut CELL: [u64; 4] = [0; 4];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    let mut acc: u64 = seed[0] ^ seed[1] ^ seed[2] ^ seed[3];
    unsafe {
        CELL = seed;
    }
    let mut i: u64 = 0;
    while i < 180 {
        unsafe {
            let v = CELL[(i & 3) as usize];
            CELL[(i & 3) as usize] = v.rotate_left(7).wrapping_add(i);
        }
        acc = acc.rotate_left(3) ^ i;
        i += 1;
    }
    unsafe {
        acc ^= CELL[0].wrapping_add(CELL[3]);
    }
    emit_le64(acc);
    exit0()
}
