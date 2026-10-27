// lz4-decode: decode the raw LZ4 block 88 || seed[0:8] || 08 00 c0 || seed[8:20].
// Per the binding description the block contains eight literals, an
// offset-eight overlapping match of length twelve, and twelve final literals,
// for 32 decoded bytes (the commission's match-length convention is
// token-low-nibble + 4; with it the described 8/12/12 split and the stated
// 32-byte output both hold exactly).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_bytes, exit0, read_seed_words};

static mut BLOCK: [u8; 24] = [0; 24];
static mut OUT: [u8; 64] = [0; 64];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let seed = read_seed_words();
    unsafe {
        BLOCK[0] = 0x88;
        let mut i = 0usize;
        while i < 8 {
            BLOCK[1 + i] = (seed[i >> 3] >> ((i & 7) << 3)) as u8;
            i += 1;
        }
        BLOCK[9] = 0x08;
        BLOCK[10] = 0x00;
        BLOCK[11] = 0xc0;
        let mut i2 = 0usize;
        while i2 < 12 {
            BLOCK[12 + i2] = (seed[(8 + i2) >> 3] >> (((8 + i2) & 7) << 3)) as u8;
            i2 += 1;
        }

        // Raw-pointer walkers: every access below is in-bounds by the fixed
        // block shape (24 input bytes; at most 8+12+12 = 32 output bytes).
        let bp = BLOCK.as_ptr();
        let op = OUT.as_mut_ptr();
        let end = 24usize;
        let mut ip = 0usize; // block position
        let mut w = 0usize; // output length
        loop {
            if ip >= end {
                break;
            }
            let token = unsafe { *bp.add(ip) } as usize;
            ip += 1;
            // literals (no length-extension bytes occur in this block)
            let mut litlen = token >> 4;
            while litlen == 15 {
                let ext = unsafe { *bp.add(ip) } as usize;
                ip += 1;
                litlen += ext;
            }
            let mut k = 0usize;
            while k < litlen {
                unsafe { *op.add(w) = *bp.add(ip) };
                ip += 1;
                w += 1;
                k += 1;
            }
            if ip >= end {
                break; // last sequence: literals only
            }
            // match offset (LE16)
            let off =
                (unsafe { *bp.add(ip) } as usize) | ((unsafe { *bp.add(ip + 1) } as usize) << 8);
            ip += 2;
            // match length: low nibble + 4 (commission convention), with
            // 255-extension support for generality
            let mut mlen = (token & 0xf) + 4;
            if (token & 0xf) == 15 {
                let mut ext = unsafe { *bp.add(ip) } as usize;
                ip += 1;
                mlen += ext;
                while ext == 255 {
                    ext = unsafe { *bp.add(ip) } as usize;
                    ip += 1;
                    mlen += ext;
                }
            }
            let mut k2 = 0usize;
            while k2 < mlen {
                unsafe { *op.add(w) = *op.add(w - off) };
                w += 1;
                k2 += 1;
            }
        }
        emit_bytes(&OUT[..32]);
    }
    exit0()
}
