// radix-sort-u64: LSD radix sort of [a,b,c,d] with 8 passes of 8 bits.
// Emit the four LE64 words ascending. Shifts only: no M extension.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut SRC: [u64; 4] = [0; 4];
static mut DST: [u64; 4] = [0; 4];
static mut COUNT: [u64; 256] = [0; 256];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    unsafe {
        SRC = seed;
        let mut pass = 0u32;
        while pass < 8 {
            let sh = pass << 3;
            // counting
            let mut i = 0usize;
            while i < 256 {
                COUNT[i] = 0;
                i += 1;
            }
            let mut i2 = 0usize;
            while i2 < 4 {
                let k = ((SRC[i2] >> sh) & 0xff) as usize;
                COUNT[k] = COUNT[k].wrapping_add(1);
                i2 += 1;
            }
            // exclusive prefix sum
            let mut acc = 0u64;
            let mut i3 = 0usize;
            while i3 < 256 {
                let c = COUNT[i3];
                COUNT[i3] = acc;
                acc = acc.wrapping_add(c);
                i3 += 1;
            }
            // scatter (stable)
            let mut i4 = 0usize;
            while i4 < 4 {
                let k = ((SRC[i4] >> sh) & 0xff) as usize;
                let pos = (COUNT[k] as usize) & 3;
                DST[pos] = SRC[i4];
                COUNT[k] = COUNT[k].wrapping_add(1);
                i4 += 1;
            }
            // swap SRC <-> DST
            let mut i5 = 0usize;
            while i5 < 4 {
                let t = SRC[i5];
                SRC[i5] = DST[i5];
                DST[i5] = t;
                i5 += 1;
            }
            pass += 1;
        }
        let mut j = 0usize;
        while j < 4 {
            emit_le64(SRC[j]);
            j += 1;
        }
    }
    exit0()
}
