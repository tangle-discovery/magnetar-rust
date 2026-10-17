//! FIPS 180-4 SHA-256: portable reference implementation plus an optional
//! SHA-NI accelerated path (x86-64 only, runtime detected, portable fallback
//! always available). All `unsafe` in this crate lives in [`sha_ni`].

use std::sync::OnceLock;

/// SHA-256 round constants (FIPS 180-4 §4.2.2).
pub(crate) const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Portable compression function: `state ^= F(block)`.
pub(crate) fn compress_portable(state: &mut [u32; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), 64);
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = 4 * i;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Dispatch one block to the best available implementation.
pub(crate) fn compress(state: &mut [u32; 8], block: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if sha_ni_enabled() {
            // SAFETY: CPU feature detected at runtime; block is 64 readable bytes.
            unsafe { sha_ni::compress(state, block.try_into().expect("64-byte block")) };
            return;
        }
    }
    compress_portable(state, block);
}

#[cfg(target_arch = "x86_64")]
fn sha_ni_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    // "sha" is std's x86 feature name for the 256-bit SHA-NI extensions.
    *ENABLED.get_or_init(|| std::arch::is_x86_feature_detected!("sha"))
}

/// Incremental SHA-256 (FIPS 180-4).
#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            h: H0,
            buf: [0; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let want = 64 - self.buf_len;
            let take = want.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            compress(&mut self.h, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            compress(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.h, &block);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SHA-256 (portable + SHA-NI dispatch).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = H0;
    let mut chunks = data.chunks_exact(64);
    for block in chunks.by_ref() {
        compress(&mut h, block);
    }
    let rem = chunks.remainder();
    let mut last = [0u8; 64];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] = 0x80;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    if rem.len() >= 56 {
        compress(&mut h, &last);
        last = [0u8; 64];
    }
    last[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &last);
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Fully portable one-shot SHA-256 (test/benchmark reference; never uses SHA-NI).
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn sha256_portable(data: &[u8]) -> [u8; 32] {
    let mut h = H0;
    let mut chunks = data.chunks_exact(64);
    for block in chunks.by_ref() {
        compress_portable(&mut h, block);
    }
    let rem = chunks.remainder();
    let mut last = [0u8; 64];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] = 0x80;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    if rem.len() >= 56 {
        compress_portable(&mut h, &last);
        last = [0u8; 64];
    }
    last[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_portable(&mut h, &last);
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// SHA-NI accelerated compression. The only `unsafe` in the mhash crate:
/// `#[target_feature]` functions are `unsafe fn` by definition; they are only
/// called after `is_x86_feature_detected!("sha256")` succeeds.
#[cfg(target_arch = "x86_64")]
pub(crate) mod sha_ni {
    use std::arch::x86_64::*;

    use super::K;

    #[inline]
    fn k4(g: usize) -> __m128i {
        // Group g of 4 round constants in lanes 0..3 (little-endian lane order).
        unsafe {
            _mm_set_epi32(
                K[4 * g + 3] as i32,
                K[4 * g + 2] as i32,
                K[4 * g + 1] as i32,
                K[4 * g] as i32,
            )
        }
    }

    /// One SHA-NI compression of a 64-byte block into `state`.
    ///
    /// Follows the reference Intel SHA-extensions sequence (Intel White Paper
    /// "Intel SHA Extensions", rev 2): state is shuffled to ABEF/CDGH form,
    /// 16 groups of 2x2 rounds run through `sha256rnds2` with the message
    /// schedule maintained by `sha256msg1`/`sha256msg2`.
    #[target_feature(enable = "sha")]
    #[target_feature(enable = "sse4.1")]
    pub unsafe fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        // Byte-swap mask: lane i big-endian -> little-endian.
        let mask = _mm_set_epi64x(
            0x0c0d_0e0f_0809_0a0b_u64 as i64,
            0x0405_0607_0001_0203_u64 as i64,
        );

        // Load state [a,b,c,d],[e,f,g,h]; rearrange to ABEF (state0) / CDGH (state1).
        let abcd = _mm_loadu_si128(state.as_ptr().cast());
        let efgh = _mm_loadu_si128(state[4..].as_ptr().cast());
        let tmp0 = _mm_shuffle_epi32(abcd, 0xB1); // [b,a,d,c]
        let mut s1 = _mm_shuffle_epi32(efgh, 0x1B); // [h,g,f,e]
        let mut s0 = _mm_alignr_epi8(tmp0, s1, 8); // [d,c,h,g]
        s1 = _mm_blend_epi16(s1, tmp0, 0xF0); // [h,g,b,a]

        let abef_save = s0;
        let cdgh_save = s1;

        let mut t: [__m128i; 4] = [s0; 4];
        let mut tmp: __m128i;

        // Rounds 0-3: W[0..4].
        t[0] = _mm_shuffle_epi8(_mm_loadu_si128(block[0..16].as_ptr().cast()), mask);
        let mut msg = _mm_add_epi32(t[0], k4(0));
        s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        s0 = _mm_sha256rnds2_epu32(s0, s1, msg);

        // Rounds 4-7.
        t[1] = _mm_shuffle_epi8(_mm_loadu_si128(block[16..32].as_ptr().cast()), mask);
        msg = _mm_add_epi32(t[1], k4(1));
        s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
        t[0] = _mm_sha256msg1_epu32(t[0], t[1]);

        // Rounds 8-11.
        t[2] = _mm_shuffle_epi8(_mm_loadu_si128(block[32..48].as_ptr().cast()), mask);
        msg = _mm_add_epi32(t[2], k4(2));
        s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
        t[1] = _mm_sha256msg1_epu32(t[1], t[2]);

        // Rounds 12-15.
        t[3] = _mm_shuffle_epi8(_mm_loadu_si128(block[48..64].as_ptr().cast()), mask);
        msg = _mm_add_epi32(t[3], k4(3));
        s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
        tmp = _mm_alignr_epi8(t[3], t[2], 4);
        t[0] = _mm_add_epi32(t[0], tmp);
        t[0] = _mm_sha256msg2_epu32(t[0], t[3]);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
        t[2] = _mm_sha256msg1_epu32(t[2], t[3]);

        // Rounds 16-63: rotating schedule; group g uses t[g % 4] as W-base.
        for g in 4..16usize {
            let cur = g & 3;
            let nxt = (cur + 1) & 3;
            let old = (cur + 3) & 3;
            msg = _mm_add_epi32(t[cur], k4(g));
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            tmp = _mm_alignr_epi8(t[cur], t[old], 4);
            t[nxt] = _mm_add_epi32(t[nxt], tmp);
            t[nxt] = _mm_sha256msg2_epu32(t[nxt], t[cur]);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
            t[old] = _mm_sha256msg1_epu32(t[old], t[cur]);
        }

        // Add saved hash and undo the lane rearrangement.
        s0 = _mm_add_epi32(s0, abef_save);
        s1 = _mm_add_epi32(s1, cdgh_save);
        tmp = _mm_shuffle_epi32(s0, 0x1B);
        s1 = _mm_shuffle_epi32(s1, 0xB1);
        s0 = _mm_blend_epi16(tmp, s1, 0xF0);
        s1 = _mm_alignr_epi8(s1, tmp, 8);
        _mm_storeu_si128(state.as_mut_ptr().cast(), s0);
        _mm_storeu_si128(state[4..].as_mut_ptr().cast(), s1);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Deterministic xorshift64* PRNG (std-only, for test pseudo-randomness).
    pub(crate) struct Rng(u64);
    impl Rng {
        pub(crate) fn new(seed: u64) -> Self {
            Rng(seed | 1)
        }
        pub(crate) fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| (self.next_u64() >> 32) as u8).collect()
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_kat_empty() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_kat_abc() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_kat_two_block() {
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_kat_million_a() {
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sha256_incremental_matches_oneshot() {
        let mut rng = Rng::new(0xDEADBEEF);
        for len in 0..200usize {
            let data = rng.bytes(len);
            let want = sha256(&data);
            for _case in 0..10 {
                let mut splits: Vec<usize> = (0..len)
                    .map(|_| (rng.next_u64() as usize) % (len + 1))
                    .collect();
                splits.push(0);
                splits.push(len);
                splits.sort_unstable();
                splits.dedup();
                let mut h = Sha256::new();
                let mut prev = 0;
                for &s in &splits {
                    h.update(&data[prev..s]);
                    prev = s;
                }
                assert_eq!(h.finalize(), want, "len={len} splits={splits:?}");
            }
        }
    }

    #[test]
    fn sha256_ni_agrees_with_portable() {
        // On x86-64 hardware with SHA-NI this cross-checks the accelerated path
        // against the portable reference; without SHA-NI both sides are portable.
        let mut rng = Rng::new(0x5EED_1234);
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 127, 128, 200, 1000] {
            let data = rng.bytes(len);
            assert_eq!(sha256(&data), sha256_portable(&data), "len={len}");
        }
    }
}
