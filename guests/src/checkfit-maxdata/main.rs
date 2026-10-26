// checkfit-maxdata: fresh-ELF rehearsal — near-maximal data segment
// (48 MiB BSS, zero file bytes; ABI caps a segment at 64 MiB). Touches the
// first and last pages only, emits a seed-derived word.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut BIG: [u64; 6291456] = [0; 6291456]; // 48 MiB BSS

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    let base = unsafe { BIG.as_mut_ptr() };
    unsafe {
        *base = seed[0];
        *base.add(6291455) = seed[3];
        let lo = *base;
        let hi = *base.add(6291455);
        emit_le64(lo ^ hi ^ seed[1] ^ seed[2]);
    }
    exit0()
}
