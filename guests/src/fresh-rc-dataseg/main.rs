// fresh-rc-dataseg: FRESH-ELF battery guest (rustc-built). Initialized
// .rodata TABLE + nonzero .data SCRATCH are READ before any write; the
// output is execution-determined from the 32-byte input.
// Model: guests/tools/fresh_models.py model_fresh_rc_dataseg.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

pub const TABLE: [u64; 32] = [
    0x0303030303030303,
    0x0101010101010101,
    0x0707070707070707,
    0x0f0f0f0f0f0f0f0f,
    0x1111111111111111,
    0x1313131313131313,
    0x1717171717171717,
    0x1f1f1f1f1f1f1f1f,
    0x0202020202020202,
    0x0404040404040404,
    0x0808080808080808,
    0x1010101010101010,
    0x2020202020202020,
    0x4040404040404040,
    0x8080808080808080,
    0x5555555555555555,
    0x3333333333333333,
    0x6666666666666666,
    0x9999999999999999,
    0xcccccccccccccccc,
    0xa5a5a5a5a5a5a5a5,
    0x5a5a5a5a5a5a5a5a,
    0x0f0e0d0c0b0a0908,
    0x0706050403020100,
    0xdeadbeefdeadbeef,
    0xcafebabecafebabe,
    0x123456789abcdef0,
    0xfeedfacefeedface,
    0x7f7f7f7f7f7f7f7f,
    0xfefefefefefefefe,
    0x6c6c6c6c6c6c6c6c,
    0x9696969696969696,
];

#[no_mangle]
pub static mut SCRATCH: [u64; 8] = [
    0x0102030405060708,
    0x1112131415161718,
    0x2122232425262728,
    0x3132333435363738,
    0x4142434445464748,
    0x5152535455565758,
    0x6162636465666768,
    0x7172737475767778,
];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let mut acc = a ^ b;
    let mut i = 0usize;
    while i < 32 {
        acc = acc.wrapping_add(TABLE[i] ^ (i as u64));
        acc ^= acc >> 7;
        acc = acc.rotate_left(3);
        i += 1;
    }
    // read the initialized .data contents BEFORE any write
    let mut s = 0u64;
    i = 0;
    while i < 8 {
        s ^= unsafe { SCRATCH[i] };
        i += 1;
    }
    acc ^= s;
    unsafe {
        SCRATCH[0] = acc;
        SCRATCH[3] = acc ^ c;
        acc ^= SCRATCH[0].wrapping_add(SCRATCH[3]);
    }
    emit_le64(acc);
    emit_le64(d ^ c ^ s);
    exit0()
}
