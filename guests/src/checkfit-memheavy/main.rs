// checkfit-memheavy: fresh-ELF rehearsal — a guest that touches many
// distinct data pages (stride-4096 write then read-back over a 1 MiB BSS)
// and emits a seed-derived checksum of what it read.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut PAGES: [u64; 131072] = [0; 131072]; // 1 MiB BSS

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    let base = unsafe { PAGES.as_mut_ptr() };
    let mut acc: u64 = 0;
    unsafe {
        // write one word per 4096-byte page: 256 pages
        let mut p: usize = 0;
        while p < 256 {
            *base.add(p * 512) = seed[p & 3].wrapping_add(p as u64);
            p += 1;
        }
        // read them back
        let mut q: usize = 0;
        while q < 256 {
            acc ^= (*base.add(q * 512)).rotate_left(q as u32 & 31);
            q += 1;
        }
    }
    emit_le64(acc);
    exit0()
}
