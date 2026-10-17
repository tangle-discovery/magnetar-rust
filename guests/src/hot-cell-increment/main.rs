// hot-cell-increment: initialize a memory cell to b, increment it 16+(a&31)
// times. Emit LE64(cell).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut CELL: u64 = 0;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, _c, _d] = read_seed_words();
    unsafe {
        CELL = b;
        let n = 16 + (a & 31);
        let mut i = 0u64;
        while i < n {
            CELL = CELL.wrapping_add(1);
            i += 1;
        }
        emit_le64(CELL);
    }
    exit0()
}
