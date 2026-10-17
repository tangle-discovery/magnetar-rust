// binary-search: sort [a,b,c] as unsigned words, emit the lower-bound
// insertion index of d as LE64.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut ARR: [u64; 3] = [0; 3];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    unsafe {
        ARR[0] = a;
        ARR[1] = b;
        ARR[2] = c;
        // insertion sort of three
        let mut i = 0usize;
        while i < 3 {
            let mut j = i;
            while j > 0 {
                if ARR[j - 1] > ARR[j] {
                    let t = ARR[j - 1];
                    ARR[j - 1] = ARR[j];
                    ARR[j] = t;
                } else {
                    break;
                }
                j -= 1;
            }
            i += 1;
        }
        // lower bound: first index with ARR[idx] >= d
        let mut lo = 0usize;
        let mut hi = 3usize;
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if ARR[mid] < d {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        emit_le64(lo as u64);
    }
    exit0()
}
