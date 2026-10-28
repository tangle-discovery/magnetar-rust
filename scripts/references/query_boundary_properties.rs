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
        let path = vec![[0x5au8; 32]; 33];
        let mut root = mhash::merkle_leaf(index, &bytes);
        for (depth, sibling) in path.iter().enumerate() {
            root = if (index >> depth) & 1 == 0 { mhash::merkle_node(&root, sibling) }
                   else { mhash::merkle_node(sibling, &root) };
        }
        assert!(crate::commit::verify_row(&root, index as usize, &bytes, &path));
        assert!(!crate::commit::verify_row(&root, (index ^ (1 << 32)) as usize, &bytes, &path));
    }
    println!("INDEPENDENT_MERKLE_PASS wide_index_cases=4");
}

fn enumerate_tail(dims: &mut Vec<(u32, u32)>, out: &mut Vec<Vec<(u32, u32)>>) {
    let mu = dims.last().unwrap().0;
    for chop in 3..=5 {
        dims.push((mu - chop, chop));
        if mu - chop <= 15 { out.push(dims.clone()); }
        else { enumerate_tail(dims, out); }
        dims.pop();
    }
}

#[test]
fn independent_all_admissible_family_shapes_and_bases() {
    let mut schedule_count = 0; let mut level_cases = 0; let mut wide = 0;
    for n in 6..=36 {
        let mut schedules = Vec::new();
        for nu in 6..=8 {
            if n < nu { continue; }
            let mut dims = vec![(n - nu, nu)];
            if n - nu <= 12 { schedules.push(dims); }
            else { enumerate_tail(&mut dims, &mut schedules); }
        }
        schedules.retain(|dims| dims.len() <= if n >= 34 { 4 } else { 3 });
        for dims in schedules {
            schedule_count += 1;
            for basis in [PcsBasis::Tensor, PcsBasis::Lagrange] {
                let p = LigeritoParams { dims: dims.clone(), queries: 149, log_inv_rate: 3, basis };
                assert!(p.validate().is_ok());
                for level in 0..p.dims.len() {
                    let rows = codeword_rows(&p, level);
                    let s = query_count(&p, level);
                    let mut tr = Transcript::new("independent-family");
                    tr.absorb_bytes(dom::PCS, &n.to_le_bytes());
                    let mut oracle = RawOracle::new("independent-family", &n.to_le_bytes());
                    let got = sample_queries(&mut tr, rows, s);
                    let mut wanted = BTreeSet::new();
                    while wanted.len() < s { wanted.insert(oracle.query(rows)); }
                    assert_eq!(got, wanted.into_iter().collect::<Vec<_>>());
                    assert_eq!(tr.challenge_field256(dom::PCS).canonical_bytes(), oracle.draw(b"MAGNETAR-CHAL"));
                    if rows > u32::MAX as usize { wide += 1; }
                    level_cases += 1;
                }
            }
        }
    }
    println!("INDEPENDENT_FAMILY_PASS schedules={schedule_count} level_basis_cases={level_cases} wide={wide}");
}

#[test]
fn independent_wide_codec_shape_roundtrip_no_codeword() {
    for n in [35, 36] {
        let p = crate::params::params_for_log_len(n);
        let mut proof = LigeritoProof { roots: vec![[0xabu8; 32]; p.r_levels()],
            rows: Vec::new(), paths: Vec::new(), rounds: vec![[F256::ZERO; 3]; p.dims[0].0 as usize], w: F256::ONE };
        for level in 0..p.dims.len() {
            proof.rows.push(vec![vec![K(123); matrix_cols(&p, level)]; query_count(&p, level)]);
            proof.paths.push(vec![vec![[0x5au8; 32]; (p.dims[level].0 + p.log_inv_rate) as usize]; query_count(&p, level)]);
        }
        let mut bytes = proof.to_bytes(&p);
        let decoded = LigeritoProof::from_bytes(&bytes, &p).unwrap();
        assert_eq!(decoded.to_bytes(&p), bytes);
        assert!(LigeritoProof::from_bytes(&bytes[..bytes.len() - 1], &p).is_none());
        bytes.push(0);
        assert!(LigeritoProof::from_bytes(&bytes, &p).is_none());
    }
    println!("INDEPENDENT_WIDE_CODEC_PASS n35_n36=2 synthetic_not_proofs");
}
