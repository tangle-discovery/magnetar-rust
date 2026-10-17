// stream-copy: copy [a,b,c,d] between disjoint arrays using loads and stores.
// Emit the destination as four LE64 words.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut SRC: [u64; 4] = [0; 4];
static mut DST: [u64; 4] = [0; 4];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    unsafe {
        SRC = seed;
        let mut i = 0usize;
        while i < 4 {
            let v = SRC[i];
            DST[i] = v;
            i += 1;
        }
        let mut j = 0usize;
        while j < 4 {
            emit_le64(DST[j]);
            j += 1;
        }
    }
    exit0()
}
