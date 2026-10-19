//! FIPS 180-4 SHA-256, backed by the RustCrypto `sha2` crate (0.10, MIT OR
//! Apache-2.0) with its x86-64 SHA-NI / aarch64 NEON runtime dispatch. The
//! portable reference implementation below is retained as the semantic
//! cross-check target for tests (`sha256_portable` vs the crate path agree
//! bit-for-bit, as they must: SHA-256 is SHA-256).
//!
//! 2026-10-19 adoption note (library/vendor lead): measured on the build host
//! (Ryzen AI MAX+ 395, SHA-NI present) the crate path hashes 1 GiB in ~2175
//! MiB/s vs ~1503 MiB/s for our former hand-rolled SHA-NI sequence (1.45x,
//! `primbench sha`), and ~1989 vs ~1340 MiB/s on the 4 KiB-chunk pattern the
//! Merkle/transcript hot path uses (1.48x). Digests are identical on every
//! cross-checked input, so proof bytes are unchanged (fibonacci 4096 proof
//! sha256 verified identical before/after the swap).

use sha2::Digest;

/// SHA-256 round constants (FIPS 180-4 §4.2.2) — reference path only.
#[cfg(test)]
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

#[cfg(test)]
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Portable compression function: `state ^= F(block)` (test reference).
#[cfg(test)]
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

/// Incremental SHA-256 (FIPS 180-4), delegating to the `sha2` crate.
#[derive(Clone)]
pub struct Sha256 {
    inner: sha2::Sha256,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            inner: sha2::Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.inner.finalize().into()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SHA-256 via the `sha2` crate (SHA-NI/NEON runtime dispatch).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Fully portable one-shot SHA-256 (test/benchmark reference).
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
    fn sha256_crate_agrees_with_portable() {
        // Cross-checks the RustCrypto path against the portable reference on
        // boundary lengths (block edges, padding edges).
        let mut rng = Rng::new(0x5EED_1234);
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 127, 128, 200, 1000] {
            let data = rng.bytes(len);
            assert_eq!(sha256(&data), sha256_portable(&data), "len={len}");
        }
    }
}
