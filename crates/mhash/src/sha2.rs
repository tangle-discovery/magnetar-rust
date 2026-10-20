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
}
