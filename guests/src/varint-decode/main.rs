// varint-decode: encode each of [a,b,c,d] & (2^56-1) as canonical unsigned
// LEB128, then decode the four values back. Emit the four LE64 words.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words};

static mut BUF: [u8; 40] = [0; 40];
static mut LEN: usize = 0;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let words = read_seed_words();
    unsafe {
        // encode
        let mut i = 0usize;
        while i < 4 {
            let mut v = words[i] & 0x00ff_ffff_ffff_ffff;
            loop {
                let mut byte = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                unsafe {
                    *BUF.as_mut_ptr().add(LEN) = byte;
                }
                LEN += 1;
                if v == 0 {
                    break;
                }
            }
            i += 1;
        }
        // decode
        let mut ip = 0usize;
        let mut j = 0usize;
        while j < 4 {
            let mut v: u64 = 0;
            let mut shift = 0u32;
            loop {
                let byte = unsafe { *BUF.as_ptr().add(ip) } as u64;
                ip += 1;
                v |= (byte & 0x7f) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
            emit_le64(v);
            j += 1;
        }
    }
    exit0()
}
