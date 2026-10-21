//! FIPS 180-4 SHA-256, delegated to the vendored `sha2` crate (RustCrypto,
//! 0.11.1; x86 SHA-NI backend selected at runtime via `cpufeatures`, portable
//! soft backend always available).
//!
//! Library-adoption decision (2026-10-20, docs/library-choices.md row
//! "SHA-256"): measured on this host, sha2 0.11.1 beats our previous
//! hand-rolled portable+SHA-NI implementation 1.53x (64-byte transcript-style
//! hashes) / 1.43x (1 MiB streams), so the primitive moved to the vendored
//! crate. The public API (`Sha256` incremental, `sha256` one-shot) is
//! unchanged; digests are FIPS 180-4 and therefore byte-identical to the
//! previous implementation (KATs below).

use sha2::block_api::compress256;
use sha2::{Digest, Sha256 as InnerSha256};

/// Incremental SHA-256 (FIPS 180-4).
#[derive(Clone)]
pub struct Sha256(InnerSha256);

impl Sha256 {
    pub fn new() -> Self {
        Sha256(InnerSha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let d = self.0.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = InnerSha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Compact per-leaf SHA-256 midstate for COLUMN-STREAMED Merkle leaves
/// ([scale-memory] the Ligerito top commitment at paper scale: the codeword
/// matrix is 16 GiB at the fib-2^20 geometry and never materializes; leaves
/// hash column-by-column instead). A leaf is
///     SHA-256(0x00 || u64_be(index) || col0 || col1 || ... || col_{m-1})
/// with every column contributing 16 bytes. Absorbing in groups of FOUR
/// columns (64 B) keeps every leaf's pending bytes at exactly 9 after each
/// group boundary (prefix 9 B; 9 + 4*16 = 73 = 64 + 9), so the whole
/// per-leaf state is 8 u32 chaining words + 9 pending bytes = 44 B
/// (vs ~112 B for a full incremental Sha256): 44 B * 2^24 leaves = 738 MiB
/// at mu0 = 21. Digests are byte-identical to `merkle_leaf` (pinned by KAT).
#[derive(Clone, Copy, Debug)]
pub struct LeafMidstate {
    h: [u32; 8],
    pend: [u8; 9],
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

impl LeafMidstate {
    /// Fresh state for `leaf(index, ...)` (prefix 0x00 || u64_be(index)).
    pub fn new(index: u64) -> Self {
        let mut pend = [0u8; 9];
        pend[0] = 0x00;
        pend[1..].copy_from_slice(&index.to_be_bytes());
        LeafMidstate { h: SHA256_IV, pend }
    }

    /// Absorb one 4-column group (64 bytes, col-major concatenation) into
    /// the stream: one full compression + a 9-byte pending rollover.
    pub fn absorb_group(&mut self, group: &[u8; 64]) {
        let mut block = [0u8; 64];
        block[..9].copy_from_slice(&self.pend);
        block[9..].copy_from_slice(&group[..55]);
        compress256(&mut self.h, &[block]);
        self.pend.copy_from_slice(&group[55..]);
    }

    /// Finish and produce the leaf digest (padding + BE bit length of the
    /// 9 + 16*n_cols byte message).
    pub fn finish(mut self, n_groups: usize) -> [u8; 32] {
        let bits = (9 + 64 * n_groups) as u64 * 8;
        let mut block = [0u8; 64];
        block[..9].copy_from_slice(&self.pend);
        block[9] = 0x80;
        block[56..].copy_from_slice(&bits.to_be_bytes());
        compress256(&mut self.h, &[block]);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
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

    /// [scale-memory] the compact per-leaf midstate produces EXACTLY
    /// `merkle_leaf(index, row)` for 4-divisible column counts (the
    /// Ligerito matrix shapes): prefix || 4-column groups.
    #[test]
    fn leaf_midstate_matches_merkle_leaf() {
        use crate::merkle::merkle_leaf;
        let mut rng = Rng::new(0xC0FFEE);
        for n_groups in [1usize, 2, 4, 16] {
            for _case in 0..16 {
                let index = rng.next_u64();
                let mut m = LeafMidstate::new(index);
                let mut row = Vec::new();
                for _ in 0..n_groups {
                    let mut group = [0u8; 64];
                    for g in group.iter_mut() {
                        *g = (rng.next_u64() >> 32) as u8;
                    }
                    row.extend_from_slice(&group);
                    m.absorb_group(&group);
                }
                assert_eq!(
                    m.finish(n_groups),
                    merkle_leaf(index, &row),
                    "n_groups={n_groups} index={index}"
                );
            }
        }
    }
}
