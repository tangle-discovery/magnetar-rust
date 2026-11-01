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

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), no_std, shifts/xors/rotates only (no M extension).
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline(always)]
fn rotr32(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

/// One-shot SHA-256 of `msg` (len must be <= 55 for a single block or the
/// guest calls it twice; supported up to two blocks worth of 119 bytes).
pub fn sha256(msg: &[u8], out: &mut [u8; 32]) {
    let mut block = [0u8; 64];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // build the padded stream in up to two 64-byte blocks
    let mut stream = [0u8; 128];
    let nblocks = if msg.len() < 56 { 1 } else { 2 };
    let total = nblocks * 64;
    let mut i = 0usize;
    while i < msg.len() {
        stream[i] = msg[i];
        i += 1;
    }
    stream[msg.len()] = 0x80;
    let bitlen = (msg.len() as u64) << 3;
    stream[total - 8] = (bitlen >> 56) as u8;
    stream[total - 7] = (bitlen >> 48) as u8;
    stream[total - 6] = (bitlen >> 40) as u8;
    stream[total - 5] = (bitlen >> 32) as u8;
    stream[total - 4] = (bitlen >> 24) as u8;
    stream[total - 3] = (bitlen >> 16) as u8;
    stream[total - 2] = (bitlen >> 8) as u8;
    stream[total - 1] = bitlen as u8;

    let mut b = 0usize;
    while b < nblocks {
        let mut k = 0usize;
        while k < 64 {
            block[k] = stream[b * 64 + k];
            k += 1;
        }
        sha256_block(&mut h, &block);
        b += 1;
    }

    let mut j = 0usize;
    while j < 8 {
        let v = h[j];
        out[j * 4] = (v >> 24) as u8;
        out[j * 4 + 1] = (v >> 16) as u8;
        out[j * 4 + 2] = (v >> 8) as u8;
        out[j * 4 + 3] = v as u8;
        j += 1;
    }
}

fn sha256_block(h: &mut [u32; 8], block: &[u8; 64]) {
    // Fully unrolled (constant indices, constant rotations, constant K
    // words): ~40% fewer cycles per compression than the loop form at
    // opt-level 3, bit-identical outputs (pinned by the workload spec
    // tests against FIPS vectors).
    let mut w = [0u32; 64];
    macro_rules! ld {
        ($t:literal) => {
            w[$t] = ((block[$t * 4] as u32) << 24)
                | ((block[$t * 4 + 1] as u32) << 16)
                | ((block[$t * 4 + 2] as u32) << 8)
                | (block[$t * 4 + 3] as u32);
        };
    }
    macro_rules! ext {
        ($t:literal) => {
            let x = w[$t - 15];
            let y = w[$t - 2];
            let s0 = rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3);
            let s1 = rotr32(y, 17) ^ rotr32(y, 19) ^ (y >> 10);
            w[$t] = w[$t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[$t - 7])
                .wrapping_add(s1);
        };
    }
    let mut a = h[0];
    let mut b2 = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];
    macro_rules! round {
        ($r:literal) => {
            let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[$r])
                .wrapping_add(w[$r]);
            let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            let maj = (a & b2) ^ ((a & c) ^ (b2 & c));
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b2;
            b2 = a;
            a = t1.wrapping_add(t2);
        };
    }
    ld!(0);
    ld!(1);
    ld!(2);
    ld!(3);
    ld!(4);
    ld!(5);
    ld!(6);
    ld!(7);
    ld!(8);
    ld!(9);
    ld!(10);
    ld!(11);
    ld!(12);
    ld!(13);
    ld!(14);
    ld!(15);
    ext!(16);
    ext!(17);
    ext!(18);
    ext!(19);
    ext!(20);
    ext!(21);
    ext!(22);
    ext!(23);
    ext!(24);
    ext!(25);
    ext!(26);
    ext!(27);
    ext!(28);
    ext!(29);
    ext!(30);
    ext!(31);
    ext!(32);
    ext!(33);
    ext!(34);
    ext!(35);
    ext!(36);
    ext!(37);
    ext!(38);
    ext!(39);
    ext!(40);
    ext!(41);
    ext!(42);
    ext!(43);
    ext!(44);
    ext!(45);
    ext!(46);
    ext!(47);
    ext!(48);
    ext!(49);
    ext!(50);
    ext!(51);
    ext!(52);
    ext!(53);
    ext!(54);
    ext!(55);
    ext!(56);
    ext!(57);
    ext!(58);
    ext!(59);
    ext!(60);
    ext!(61);
    ext!(62);
    ext!(63);
    round!(0);
    round!(1);
    round!(2);
    round!(3);
    round!(4);
    round!(5);
    round!(6);
    round!(7);
    round!(8);
    round!(9);
    round!(10);
    round!(11);
    round!(12);
    round!(13);
    round!(14);
    round!(15);
    round!(16);
    round!(17);
    round!(18);
    round!(19);
    round!(20);
    round!(21);
    round!(22);
    round!(23);
    round!(24);
    round!(25);
    round!(26);
    round!(27);
    round!(28);
    round!(29);
    round!(30);
    round!(31);
    round!(32);
    round!(33);
    round!(34);
    round!(35);
    round!(36);
    round!(37);
    round!(38);
    round!(39);
    round!(40);
    round!(41);
    round!(42);
    round!(43);
    round!(44);
    round!(45);
    round!(46);
    round!(47);
    round!(48);
    round!(49);
    round!(50);
    round!(51);
    round!(52);
    round!(53);
    round!(54);
    round!(55);
    round!(56);
    round!(57);
    round!(58);
    round!(59);
    round!(60);
    round!(61);
    round!(62);
    round!(63);
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b2);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
