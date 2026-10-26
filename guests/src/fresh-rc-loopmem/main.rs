// fresh-rc-loopmem: FRESH-ELF battery guest (rustc-built). A 4 KiB NONZERO
// .data table (const-evaluated initializer lands in the RW segment) is read,
// modified and written over three passes; checksum + spot entries emitted.
// Model: guests/tools/fresh_models.py model_fresh_rc_loopmem.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

const fn mk_table() -> [u64; 512] {
    let mut t = [0u64; 512];
    let mut i = 0usize;
    while i < 512 {
        let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 31;
        x = x.wrapping_add(i as u64);
        x ^= x << 7;
        t[i] = x;
        i += 1;
    }
    t
}

static mut T: [u64; 512] = mk_table();

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let key = a ^ b.rotate_left(13) ^ c.rotate_right(7) ^ d;
    let mut pass = 0u64;
    while pass < 2 {
        let mut i = 0usize;
        while i < 512 {
            unsafe {
                let v = T[i];
                let w = v ^ key.wrapping_add(pass).rotate_left(i as u32 & 31);
                T[i] = w;
            }
            i += 1;
        }
        pass += 1;
    }
    let mut acc = key;
    let mut i = 0usize;
    while i < 512 {
        acc = acc.wrapping_add(unsafe { T[i] }).rotate_left(1);
        i += 1;
    }
    unsafe {
        emit_le64(acc);
        emit_le64(T[0]);
        emit_le64(T[511]);
        emit_le64(T[1] ^ T[510]);
    }
    exit0()
}
