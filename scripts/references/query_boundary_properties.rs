// Included as a child module of evalarg in a disposable source worktree.
// No codeword or huge proof allocation: only O(S) indices and hash staging.
use super::*;
use std::collections::BTreeSet;

// Independent framing oracle uses SHA bytes, never Transcript or field casts.
struct RawOracle { state: [u8; 32], counter: u32 }
impl RawOracle {
    fn new(label: &str, message: &[u8]) -> Self {
        let mut b = b"MAGNETAR-TS".to_vec(); b.extend_from_slice(label.as_bytes());
        let old = mhash::sha2::sha256(&b);
        let mut b = b"MAGNETAR-ABS".to_vec(); b.extend_from_slice(&dom::PCS.to_be_bytes());
        b.extend_from_slice(&(message.len() as u32).to_be_bytes());
        b.extend_from_slice(message); b.extend_from_slice(&old);
        Self { state: mhash::sha2::sha256(&b), counter: 0 }
    }
    fn draw(&mut self, tag: &[u8]) -> [u8; 32] {
        let mut b = tag.to_vec(); b.extend_from_slice(&dom::PCS.to_be_bytes());
        b.extend_from_slice(&self.state); b.extend_from_slice(&self.counter.to_be_bytes());
        self.counter += 1; mhash::sha2::sha256(&b)
    }
    fn query(&mut self, rows: usize) -> usize {
        if rows <= u32::MAX as usize {
            let n = rows as u64;
            let threshold = (u32::MAX as u64 / n) * n;
            loop {
                let h = self.draw(b"MAGNETAR-U32");
                let x = u32::from_be_bytes(h[..4].try_into().unwrap()) as u64;
                if x < threshold { return (x % n) as usize; }
            }
        }
        let h = self.draw(b"MAGNETAR-CHAL");
        (u64::from_le_bytes(h[..8].try_into().unwrap()) & ((rows - 1) as u64)) as usize
    }
}

#[test]
fn independent_all_envelope_raw_digest_and_following_challenge() {
    assert!(usize::BITS >= 64, "declared wide envelope requires 64-bit host");
    let mut shapes = 0; let mut wide = 0;
    for seed in 0u32..16 {
        let message = seed.to_le_bytes();
        for n in 6..=crate::params::MAX_LOG_LEN {
            let p = crate::params::params_for_log_len(n);
            for level in 0..p.dims.len() {
                let rows = codeword_rows(&p, level);
                let count = query_count(&p, level);
                assert_eq!(rows as u64, 1u64 << (p.dims[level].0 + p.log_inv_rate));
                assert_eq!(count, 149.min(rows));
                let mut tr = Transcript::new("independent-public-layout-v2");
                tr.absorb_bytes(dom::PCS, &message);
                let mut oracle = RawOracle::new("independent-public-layout-v2", &message);
                let q = sample_queries(&mut tr, rows, count);
                let mut wanted = BTreeSet::new();
                while wanted.len() < count { wanted.insert(oracle.query(rows)); }
                assert_eq!(q, wanted.into_iter().collect::<Vec<_>>(), "seed={seed} n={n} level={level}");
                assert_eq!(tr.challenge_field256(dom::PCS).canonical_bytes(), oracle.draw(b"MAGNETAR-CHAL"));
                assert!(q.iter().all(|&i| i < rows));
                assert!(q.windows(2).all(|w| w[0] < w[1]));
                if rows > u32::MAX as usize {
                    wide += 1;
                    assert!(q.iter().any(|&i| i >= rows / 2));
                    assert!(q.iter().any(|&i| i < rows / 2));
                }
                shapes += 1;
            }
        }
    }
    println!("INDEPENDENT_QUERY_PASS shapes={shapes} wide={wide} codeword_allocations=0");
}

#[test]
fn independent_legacy_nonpower_bounds_and_zero_draws() {
    for rows in [1usize, 2, 3, 7, 255, 256, 65535, 1 << 31, u32::MAX as usize] {
        for count in [0, rows.min(149)] {
            let message = b"legacy-nonpower";
            let mut got = Transcript::new("independent-public-layout-v2"); got.absorb_bytes(dom::PCS, message);
            let mut oracle = RawOracle::new("independent-public-layout-v2", message);
            let q = sample_queries(&mut got, rows, count);
            let mut want = BTreeSet::new();
            while want.len() < count { want.insert(oracle.query(rows)); }
            assert_eq!(q, want.into_iter().collect::<Vec<_>>());
            assert_eq!(got.challenge_field256(dom::PCS).canonical_bytes(), oracle.draw(b"MAGNETAR-CHAL"));
        }
    }
    println!("INDEPENDENT_LEGACY_PASS bounds=9 count_modes=2");
}

#[test]
fn independent_wide_merkle_indices_and_serialization() {
    let row = [K(0x123456789abcdef), K(1 << 127)];
    let bytes: Vec<_> = row.iter().flat_map(|x| x.canonical_bytes()).collect();
    for index in [0u64, (1 << 32) - 1, 1 << 32, (1 << 33) - 1] {
        let mut b = vec![0]; b.extend_from_slice(&index.to_be_bytes()); b.extend_from_slice(&bytes);
        assert_eq!(mhash::merkle_leaf(index, &bytes), mhash::sha2::sha256(&b));
        assert_ne!(mhash::merkle_leaf(index, &bytes), mhash::merkle_leaf(index ^ (1 << 32), &bytes));
    }
    println!("INDEPENDENT_MERKLE_PASS wide_index_cases=4");
}
