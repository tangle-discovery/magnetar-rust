//! A deterministic classical prefix-database extractor for the source's
//! indexed leaves and fixed-height binary nodes. It performs no hash queries.
//! The controlled query log wraps native SHA-256; it is not an instrumented
//! trace of an arbitrary prover, nor a measurement of quantum hash queries.
use super::{bytes, ensure, erasure, Oracle, R};
use mfield::K;
use mhash::sha256;
use mpcs::commit::{verify_row, LigeritoParams};
use std::collections::BTreeMap;
type Digest = [u8; 32];
#[derive(Default)]
struct ClassicalLog {
    entries: BTreeMap<Digest, Vec<u8>>,
    calls: usize,
}
#[derive(Clone)]
struct Snapshot {
    entries: BTreeMap<Digest, Vec<u8>>,
    calls: usize,
}
pub(super) struct FixedRows {
    root: Digest,
    height: u32,
    width: usize,
    rows: BTreeMap<usize, Vec<K>>,
    paths: BTreeMap<usize, Vec<Digest>>,
}
impl FixedRows {
    pub(super) fn geometry(&self) -> (u32, usize) {
        (self.height, self.width)
    }
    pub(super) fn rows(&self) -> &BTreeMap<usize, Vec<K>> {
        &self.rows
    }
    fn zero_completed(&self) -> Oracle {
        // Virtual IOP oracle: this is a canonical completion of the extracted
        // partial word, not a claim that its Merkle hash equals source_root.
        let mut rows = vec![vec![K::ZERO; self.width]; 1usize << self.height];
        for (&i, row) in &self.rows {
            rows[i] = row.clone();
        }
        Oracle { rows }
    }
}
impl ClassicalLog {
    fn query(&mut self, input: Vec<u8>) -> R<Digest> {
        let out = sha256(&input);
        self.calls += 1;
        if let Some(previous) = self.entries.get(&out) {
            ensure(
                *previous == input,
                "classical prefix log contains distinct preimages for one digest",
            )?;
        }
        self.entries.insert(out, input);
        Ok(out)
    }
    fn leaf(&mut self, index: usize, row: &[K]) -> R<Digest> {
        let mut input = vec![0];
        input.extend_from_slice(&(index as u64).to_be_bytes());
        input.extend_from_slice(&bytes(row));
        self.query(input)
    }
    fn node(&mut self, left: Digest, right: Digest) -> R<Digest> {
        let mut input = vec![1];
        input.extend_from_slice(&left);
        input.extend_from_slice(&right);
        self.query(input)
    }
    fn tree(&mut self, rows: &[Vec<K>], start: usize) -> R<Digest> {
        ensure(rows.len().is_power_of_two(), "prefix tree geometry")?;
        let mut level = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            level.push(self.leaf(start + i, r)?);
        }
        while level.len() > 1 {
            let mut next = Vec::new();
            for pair in level.chunks_exact(2) {
                next.push(self.node(pair[0], pair[1])?);
            }
            level = next;
        }
        Ok(level[0])
    }
    fn freeze(&self) -> Snapshot {
        Snapshot {
            entries: self.entries.clone(),
            calls: self.calls,
        }
    }
}
impl Snapshot {
    fn extract(&self, p: &LigeritoParams, root: Digest) -> R<FixedRows> {
        p.validate()?;
        ensure(p.dims.len() == 1, "one raw oracle per prefix extraction")?;
        let (mu, nu) = p.dims[0];
        let height = mu + p.log_inv_rate;
        let width = 1usize << nu;
        let n = 1usize << height;
        let mut nodes = Vec::new();
        for (&digest, input) in &self.entries {
            if input.len() == 65 && input[0] == 1 {
                nodes.push((
                    digest,
                    <Digest>::try_from(&input[1..33]).unwrap(),
                    <Digest>::try_from(&input[33..65]).unwrap(),
                ));
            }
        }
        let mut rows = BTreeMap::new();
        let mut paths = BTreeMap::new();
        // Bottom-up dynamic programming, per indexed leaf. A naive top-down
        // walk may expand exponentially through a small shared/cyclic DAG.
        // At each public depth this walk has at most one state per logged node:
        // O(leaves * height * nodes * log(nodes)) work, plus input bytes.
        for (&leaf, input) in &self.entries {
            if input.len() != 9 + 16 * width || input[0] != 0 {
                continue;
            }
            let index = u64::from_be_bytes(input[1..9].try_into().unwrap());
            let Ok(index) = usize::try_from(index) else {
                continue;
            };
            if index >= n {
                continue;
            }
            let mut states = BTreeMap::from([(leaf, Vec::<Digest>::new())]);
            for depth in 0..height {
                let bit = (index >> depth) & 1;
                let mut next = BTreeMap::new();
                for &(parent, left, right) in &nodes {
                    let (child, sibling) = if bit == 0 {
                        (left, right)
                    } else {
                        (right, left)
                    };
                    if let Some(path) = states.get(&child) {
                        let mut path = path.clone();
                        path.push(sibling);
                        next.entry(parent).or_insert(path);
                    }
                }
                states = next;
                if states.is_empty() {
                    break;
                }
            }
            if let Some(path) = states.remove(&root) {
                let row: Vec<_> = input[9..]
                    .chunks_exact(16)
                    .map(|c| K(u128::from_le_bytes(c.try_into().unwrap())))
                    .collect();
                if let Some(previous) = rows.insert(index, row.clone()) {
                    ensure(previous == row, "prefix extracted inconsistent row values")?;
                }
                paths.insert(index, path);
            }
        }
        Ok(FixedRows {
            root,
            height,
            width,
            rows,
            paths,
        })
    }
}
fn native_opening_check(fixed: &FixedRows) -> R<()> {
    // An external native control, separate from the read-only extractor.
    for (&q, row) in &fixed.rows {
        ensure(
            fixed.paths[&q].len() == fixed.height as usize,
            "prefix path depth",
        )?;
        ensure(
            verify_row(&fixed.root, q, &bytes(row), &fixed.paths[&q]),
            "prefix extractor differs from native Merkle verification",
        )?;
    }
    Ok(())
}
pub(super) fn controls() -> (usize, usize) {
    let p = LigeritoParams {
        dims: vec![(2, 1)],
        queries: 5,
        log_inv_rate: 2,
        basis: mpcs::rs::PcsBasis::Tensor,
    };
    let table: Vec<_> = (0..8).map(|i| K(19 + 71 * i)).collect();
    let o = Oracle::encoded(&table, &p, 0);
    let mut log = ClassicalLog::default();
    let root = log.tree(&o.rows, 0).unwrap();
    assert_eq!(root, o.root());
    let prefix = log.freeze();
    let all = prefix.extract(&p, root).unwrap();
    assert_eq!(all.rows.len(), 16);
    native_opening_check(&all).unwrap();
    let full = erasure::recover_snapshot(&p, &all, 6).unwrap();
    assert_eq!(full, (table.clone(), 0, true));
    let before = prefix.calls;
    log.query(b"a later oracle call cannot fill the frozen prefix".to_vec())
        .unwrap();
    assert_eq!(prefix.calls, before);
    let again = prefix.extract(&p, root).unwrap();
    assert_eq!(again.rows, all.rows);
    assert_eq!(prefix.calls, before);
    // A genuine source-framed commitment with an opaque right subtree. Its
    // left openings authenticate, but the prefix log contains no right leaves.
    // No PCS proof is constructed or accepted in this control.
    let mut partial = ClassicalLog::default();
    let left = partial.tree(&o.rows[..8], 0).unwrap();
    let opaque = [0x42; 32];
    assert!(!partial.entries.contains_key(&opaque));
    let root = partial.node(left, opaque).unwrap();
    let snapshot = partial.freeze();
    let known = snapshot.extract(&p, root).unwrap();
    assert_eq!(known.rows.len(), 8);
    native_opening_check(&known).unwrap();
    let recovered = erasure::recover_snapshot(&p, &known, 0).unwrap();
    assert_eq!(recovered, (table.clone(), 8, false));
    assert!(erasure::recover_snapshot(&p, &known, 6).is_err());
    let virtual_oracle = known.zero_completed();
    for (&i, row) in known.rows() {
        assert_eq!(virtual_oracle.rows[i], *row);
    }
    assert!(virtual_oracle.rows[8..]
        .iter()
        .all(|r| r.iter().all(|&x| x == K::ZERO)));
    // This particular completion is far; the IOP's far-oracle branch, not a
    // fictitious unique-completion promise, must handle it.
    assert!(super::decoder::extract_table(&virtual_oracle.rows, 2, 2, p.basis, 6).is_none());
    // Omit the commitment's own node query: no complete prefix path exists.
    let mut cut = snapshot.clone();
    cut.entries.remove(&root);
    let empty = cut.extract(&p, root).unwrap();
    assert!(empty.rows.is_empty());
    assert!(erasure::recover_snapshot(&p, &empty, 0).is_err());
    // A known node reused at every parent height forms a tiny DAG; extraction
    // remains polynomial in logged queries and checks the leaf's absolute index.
    let mut dag = ClassicalLog::default();
    let mut d = dag.leaf(0, &o.rows[0]).unwrap();
    for _ in 0..20 {
        d = dag.node(d, d).unwrap();
    }
    let dp = LigeritoParams {
        dims: vec![(18, 1)],
        queries: 149,
        log_inv_rate: 2,
        basis: mpcs::rs::PcsBasis::Tensor,
    };
    let dag_prefix = dag.freeze();
    let expanded = dag_prefix.extract(&dp, d).unwrap();
    assert_eq!(expanded.rows.len(), 1);
    assert_eq!(expanded.rows[&0], o.rows[0]);
    native_opening_check(&expanded).unwrap();
    assert!(erasure::recover_snapshot(&dp, &expanded, 0).is_err());
    // Wrong expected width must not reinterpret the available K row bytes.
    let wrong = LigeritoParams {
        dims: vec![(2, 2)],
        ..p.clone()
    };
    let wrong_rows = prefix.extract(&wrong, all.root).unwrap();
    assert!(wrong_rows.rows.is_empty());
    println!("MERKLE_PREFIX full_rows=16 partial_rows=8 opaque_rows=8 dag_log_queries={} dag_defined_rows=1 snapshots_immutable=true virtual_completion_fixed=true extractor_hash_queries=0 negative_rejected=4",dag_prefix.calls);
    (3, 4)
}
