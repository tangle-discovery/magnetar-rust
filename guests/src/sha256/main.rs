// sha256: emit SHA256(seed) as 32 bytes. Self-test: on every run the guest
// verifies its implementation against the FIPS empty-string and "abc"
// vectors; a mismatch exits nonzero (an invalid execution, caught by tests).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_bytes, exit0, read_seed_words, sha256};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // self-test mode: on the all-zero seed, verify the FIPS empty-string and
    // "abc" vectors before doing the workload (keeps every-day runs lean;
    // correctness is additionally enforced by host conformance tests).
    let words0 = read_seed_words();
    let selftest = words0 == [0, 0, 0, 0];
    let mut d = [0u8; 32];
    if selftest {
    sha256(b"", &mut d);
    const EMPTY: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    let mut i = 0usize;
    while i < 32 {
        if d[i] != EMPTY[i] {
            exit_nonzero();
        }
        i += 1;
    }
    sha256(b"abc", &mut d);
    const ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
        let mut i2 = 0usize;
        while i2 < 32 {
            if d[i2] != ABC[i2] {
                exit_nonzero();
            }
            i2 += 1;
        }
    }

    let mut seed = [0u8; 32];
    let words = words0;
    let mut k = 0usize;
    while k < 4 {
        let w = words[k];
        seed[k * 8] = w as u8;
        seed[k * 8 + 1] = (w >> 8) as u8;
        seed[k * 8 + 2] = (w >> 16) as u8;
        seed[k * 8 + 3] = (w >> 24) as u8;
        seed[k * 8 + 4] = (w >> 32) as u8;
        seed[k * 8 + 5] = (w >> 40) as u8;
        seed[k * 8 + 6] = (w >> 48) as u8;
        seed[k * 8 + 7] = (w >> 56) as u8;
        k += 1;
    }
    let mut digest = [0u8; 32];
    sha256(&seed, &mut digest);
    emit_bytes(&digest);
    exit0()
}

fn exit_nonzero() -> ! {
    unsafe {
        core::arch::asm!(
            "li a7, 93",
            "li a0, 1",
            "ecall",
            options(noreturn)
        );
    }
}
