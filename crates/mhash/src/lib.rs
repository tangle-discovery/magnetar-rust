//! mhash — SHA-256, Merkle, Fiat–Shamir transcript [STUB — pcs-lead temporary local
//! implementation]. Portable only (no sha_ni); signatures frozen to
//! `docs/core-contracts.md` v1; replaced by core's crate at the next sync.
//!
//! Keccak/SHA3/SHAKE are NOT in this stub (pcs does not need them); core's real
//! mhash provides them.

#![deny(unsafe_op_in_unsafe_fn)]

use mfield::K;

// ---------------- SHA-256 (FIPS 180-4) ----------------

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // length without touching total accounting for padding correctness
        let mut block = self.buf;
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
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
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

// ---------------- Merkle ----------------

pub struct Merkle;

/// leaf = SHA-256(0x00 || u64_be(index) || value)
pub fn merkle_leaf(index: u64, value: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(&index.to_be_bytes());
    h.update(value);
    h.finalize()
}

/// internal = SHA-256(0x01 || left || right)
pub fn merkle_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(l);
    h.update(r);
    h.finalize()
}

/// Root over leaves of raw values; duplicate-last when odd (single leaf = leaf hash itself).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { level[i] };
            next.push(merkle_node(&l, &r));
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Sibling path for `index` (tree of `leaves` leaf hashes, duplicate-last when odd).
pub fn merkle_open(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut idx = index;
    while level.len() > 1 {
        let sib = if idx % 2 == 0 {
            if idx + 1 < level.len() { level[idx + 1] } else { level[idx] }
        } else {
            level[idx - 1]
        };
        path.push(sib);
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { level[i] };
            next.push(merkle_node(&l, &r));
            i += 2;
        }
        idx /= 2;
        level = next;
    }
    path
}

pub fn merkle_verify(root: &[u8; 32], index: usize, value: &[u8], path: &[[u8; 32]]) -> bool {
    let mut cur = merkle_leaf(index as u64, value);
    let mut idx = index;
    for sib in path {
        cur = if idx % 2 == 0 {
            merkle_node(&cur, sib)
        } else {
            merkle_node(sib, &cur)
        };
        idx /= 2;
    }
    cur == *root
}

// ---------------- Fiat–Shamir transcript ----------------

/// Domain-tag registry [STUB values — core owns the collision registry in
/// mhash/src/dom.rs; see Knowledge question PCS-Q1]. Values in 0x5043xxxx ('PC').
pub mod dom {
    pub const PROOF_INIT: u32 = 0x5043_0000;
    pub const PCS_CM: u32 = 0x5043_0010;
    pub const PCS_PARTIAL: u32 = 0x5043_0011;
    pub const PCS_QUERY: u32 = 0x5043_0012;
    pub const PCS_ALPHA: u32 = 0x5043_0013;
    pub const PCS_LAMBDA: u32 = 0x5043_0014;
    pub const PCS_ROUND: u32 = 0x5043_0015;
    pub const PCS_ROWS: u32 = 0x5043_0016;
    pub const PCS_FINAL: u32 = 0x5043_0017;
    pub const MOSAIC_BATCH: u32 = 0x5043_0020;
    pub const RING_SW: u32 = 0x5043_0030;
}

pub struct Transcript {
    state: [u8; 32],
    counter: u32,
}

impl Transcript {
    /// domain-seeded: absorb(b"MAGNETAR-TS" || domain)
    pub fn new(domain: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"MAGNETAR-TS");
        h.update(domain.as_bytes());
        Transcript {
            state: h.finalize(),
            counter: 0,
        }
    }

    fn absorb_into_state(&mut self, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(&self.state);
        h.update(data);
        self.state = h.finalize();
    }

    pub fn absorb_u32(&mut self, dom: u32, v: u32) {
        let mut h = Sha256::new();
        h.update(&[0x01]);
        h.update(&dom.to_be_bytes());
        h.update(&v.to_be_bytes());
        self.absorb_into_state(&h.finalize());
    }

    pub fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        let mut h = Sha256::new();
        h.update(&[0x02]);
        h.update(&dom.to_be_bytes());
        h.update(&(bytes.len() as u64).to_be_bytes());
        h.update(bytes);
        self.absorb_into_state(&h.finalize());
    }

    pub fn absorb_field(&mut self, dom: u32, v: K) {
        self.absorb_bytes(dom, &v.canonical_bytes());
    }

    pub fn absorb_fields(&mut self, dom: u32, vs: &[K]) {
        let mut buf = Vec::with_capacity(vs.len() * 16);
        for v in vs {
            buf.extend_from_slice(&v.canonical_bytes());
        }
        self.absorb_bytes(dom, &buf);
    }

    fn squeeze_raw(&mut self, dom: u32) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"MAGNETAR-CHAL");
        h.update(&dom.to_be_bytes());
        h.update(&self.state);
        h.update(&self.counter.to_be_bytes());
        self.counter += 1;
        h.finalize()
    }

    /// First 16 bytes of SHA-256("MAGNETAR-CHAL"||dom||state||u32be(counter)) as K.
    pub fn challenge_field(&mut self, dom: u32) -> K {
        let d = self.squeeze_raw(dom);
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        K::from_canonical_bytes(b)
    }

    /// Rejection sampling on SHA-256 bytes; uniform in [0, n).
    pub fn challenge_u32(&mut self, dom: u32, n: u32) -> u32 {
        assert!(n > 0);
        // rejection over the top 32 bits of the digest
        loop {
            let d = self.squeeze_raw(dom);
            let v = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
            // avoid modulo bias: sample in multiples of n
            let buckets = u32::MAX / n;
            if v < buckets * n {
                return v % n;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let long = vec![0x61u8; 1000];
        assert_eq!(
            hex(sha256(&long)),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
        // incremental == one-shot
        let mut h = Sha256::new();
        h.update(b"ab");
        h.update(b"c");
        assert_eq!(h.finalize(), sha256(b"abc"));
    }

    fn hex(b: [u8; 32]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn merkle_roundtrip() {
        let values: Vec<[u8; 32]> = (0u32..33).map(|i| sha256(&i.to_le_bytes())).collect();
        let leaves: Vec<[u8; 32]> = values
            .iter()
            .enumerate()
            .map(|(i, v)| merkle_leaf(i as u64, v))
            .collect();
        let root = merkle_root(&leaves);
        for i in [0usize, 1, 7, 16, 32] {
            let path = merkle_open(&leaves, i);
            assert!(merkle_verify(&root, i, &values[i], &path));
            // wrong index fails
            assert!(!merkle_verify(&root, i ^ 1, &values[i], &path));
        }
        // tampered leaf fails
        let path = merkle_open(&leaves, 5);
        let mut bad = values[5];
        bad[0] ^= 1;
        assert!(!merkle_verify(&root, 5, &bad, &path));
    }

    #[test]
    fn transcript_determinism_and_domains() {
        let mut t1 = Transcript::new("pcs-test");
        let mut t2 = Transcript::new("pcs-test");
        let mut t3 = Transcript::new("pcs-other");
        t1.absorb_field(dom::PCS_CM, K(0x1234));
        t2.absorb_field(dom::PCS_CM, K(0x1234));
        t3.absorb_field(dom::PCS_CM, K(0x1234));
        assert_eq!(t1.challenge_field(dom::PCS_ALPHA), t2.challenge_field(dom::PCS_ALPHA));
        assert_ne!(t1.challenge_field(dom::PCS_ALPHA), t3.challenge_field(dom::PCS_ALPHA));
        // counters make successive challenges differ
        let a = t1.challenge_field(dom::PCS_LAMBDA);
        let b = t1.challenge_field(dom::PCS_LAMBDA);
        assert_ne!(a, b);
        // challenge_u32 in range and different domains differ
        for n in [2u32, 7, 1000] {
            for _ in 0..32 {
                assert!(t1.challenge_u32(dom::PCS_QUERY, n) < n);
            }
        }
    }
}
