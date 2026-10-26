// probe: which explicit registers can a rustc riscv64 asm! block name?
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};
use core::arch::asm;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, _c, _d] = read_seed_words();
    let (mut r8, mut r9, mut r3, mut r4, mut r31): (u64, u64, u64, u64, u64);
    unsafe {
        asm!(
            "mv x8, x10",
            "mv x9, x8",
            "mv x3, x9",
            "mv x4, x3",
            "rori x31, x4, 8",
            inlateout("x10") a,
            lateout("x8") r8,
            lateout("x9") r9,
            lateout("x3") r3,
            lateout("x4") r4,
            lateout("x31") r31,
        );
    }
    emit_le64(r8);
    emit_le64(r9);
    emit_le64(r3);
    emit_le64(r4);
    emit_le64(r31);
    exit0()
}
