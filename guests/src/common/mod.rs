// magnetar guests: shared no_std runtime.
// Included from each guest via: #[path = "../common/mod.rs"] mod common;
//
// Guest execution ABI (docs/ARCHITECTURE.md):
//   - registers zero except sp=0xfffff000; entry _start; uncompressed RV64I only
//   - ECALL a7=1 -> a0 = input length (32)
//   - ECALL a7=2 -> a0 = LE u64 of input[a0..a0+8] (zero-padded; >=32 gives 0)
//   - ECALL a7=3 -> append low a1 (1..=8) bytes of a0, LE, to public output
//   - ECALL a7=93 -> halt iff a0 == 0
//
// NO u64 multiply/divide/rem anywhere: M is rejected by the normalizer.

#![allow(dead_code)]

use core::arch::asm;

#[inline(always)]
fn ecall(a7: u64, a0: u64, a1: u64) -> u64 {
    let ret: u64;
    unsafe {
        asm!(
            "ecall",
            in("a7") a7,
            in("a0") a0,
            in("a1") a1,
            lateout("a0") ret,
            options(nostack),
        );
    }
    ret
}

/// ECALL 1: input length (always 32).
pub fn input_len() -> u64 {
    ecall(1, 0, 0)
}

/// ECALL 2: read <=8 input bytes at `off`, zero-pad right, LE u64.
#[inline(always)]
pub fn read_word(off: u64) -> u64 {
    ecall(2, off, 0)
}

/// ECALL 3: append the low `n` (1..=8) bytes of `v` in LE order.
#[inline(always)]
pub fn emit_le(v: u64, n: u64) {
    let _ = ecall(3, v, n);
}

pub fn emit_le64(v: u64) {
    emit_le(v, 8);
}

/// Emit a byte slice as a sequence of <=8-byte LE chunks.
pub fn emit_bytes(bytes: &[u8]) {
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let mut w: u64 = 0;
        let mut s = 0u32;
        while s < 64 {
            let b = bytes[i + (s as usize >> 3)] as u64;
            w |= b << s;
            s += 8;
        }
        emit_le64(w);
        i += 8;
    }
    let rem = bytes.len() - i;
    if rem > 0 {
        let mut w: u64 = 0;
        let mut s = 0u32;
        while s < (rem as u32) << 3 {
            let b = bytes[i + (s as usize >> 3)] as u64;
            w |= b << s;
            s += 8;
        }
        emit_le(w, rem as u64);
    }
}

/// The 32-byte seed as four little-endian u64 words (a, b, c, d).
pub fn read_seed_words() -> [u64; 4] {
    [read_word(0), read_word(8), read_word(16), read_word(24)]
}

/// ECALL 93 with a0=0: halt successfully.
pub fn exit0() -> ! {
    ecall(93, 0, 0);
    loop {}
}

// ---------------------------------------------------------------------------
// 256-bit little-endian limb arithmetic ([u64; 4], limb 0 = least significant).
// Adds/subs/borrows/compares only — no M-extension instructions.
// ---------------------------------------------------------------------------

pub type U256 = [u64; 4];

pub fn u256_is_zero(x: &U256) -> bool {
    (x[0] | x[1] | x[2] | x[3]) == 0
}

/// Returns (sum, carry-out).
pub fn u256_add(x: &U256, y: &U256) -> (U256, u64) {
    let mut r = [0u64; 4];
    let mut c = 0u64;
    let mut i = 0usize;
    while i < 4 {
        let (s1, c1) = x[i].overflowing_add(y[i]);
        let (s2, c2) = s1.overflowing_add(c);
        r[i] = s2;
        c = (c1 as u64) | (c2 as u64);
        i += 1;
    }
    (r, c)
}

/// x - y mod 2^256; returns (difference, borrow-out).
pub fn u256_sub(x: &U256, y: &U256) -> (U256, u64) {
    let mut r = [0u64; 4];
    let mut b = 0u64;
    let mut i = 0usize;
    while i < 4 {
        let (d1, b1) = x[i].overflowing_sub(y[i]);
        let (d2, b2) = d1.overflowing_sub(b);
        r[i] = d2;
        b = (b1 as u64) | (b2 as u64);
        i += 1;
    }
    (r, b)
}

/// x < y (unsigned 256-bit).
pub fn u256_lt(x: &U256, y: &U256) -> bool {
    let mut i = 4usize;
    while i > 0 {
        i -= 1;
        if x[i] != y[i] {
            return x[i] < y[i];
        }
    }
    false
}

pub fn u256_ge(x: &U256, y: &U256) -> bool {
    !u256_lt(x, y)
}

// ---------------------------------------------------------------------------
// Runtime support symbols rustc/lld expect, implemented with byte loads/stores.
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0usize;
    while i < n {
        *dest.add(i) = *src.add(i);
        i += 1;
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0usize;
    if (src as usize) < (dest as usize) {
        i = n;
        while i > 0 {
            i -= 1;
            *dest.add(i) = *src.add(i);
        }
    } else {
        while i < n {
            *dest.add(i) = *src.add(i);
            i += 1;
        }
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memset(dest: *mut u8, c: i32, n: usize) -> *mut u8 {
    let v = (c & 0xff) as u8;
    let mut i = 0usize;
    while i < n {
        *dest.add(i) = v;
        i += 1;
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let x = *a.add(i);
        let y = *b.add(i);
        if x != y {
            return if x < y { -1 } else { 1 };
        }
        i += 1;
    }
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
