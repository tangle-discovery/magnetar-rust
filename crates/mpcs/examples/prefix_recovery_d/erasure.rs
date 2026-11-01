//! Recovery from an authenticated, immutable *partial* row oracle.
//!
//! The relation "there exists a table with <=e discrepancies among defined
//! rows" is monotone under erasure. Its unique-witness decoder additionally
//! requires m >= k+2e; erasure does not preserve that condition. Unknown rows
//! cannot be counted as matches or as authenticated full-oracle proximity.
use super::{bytes, decoder, ensure, Oracle, R};
use mfield::K;
use mhash::{merkle_leaf, merkle_node};
use mpcs::{
    commit::{verify_row, LigeritoParams},
    rs::{lagrange_row, tensor_row, PcsBasis},
    tower,
};
use std::collections::BTreeMap;

#[derive(Clone)]
struct Opening {
    index: usize,
    row: Vec<K>,
    path: Vec<[u8; 32]>,
}
struct PrefixRows {
    p: LigeritoParams,
    rows: BTreeMap<usize, Vec<K>>,
    n: usize,
    k: usize,
    width: usize,
}
struct Recovered {
    table: Vec<K>,
    bad: usize,
    erased: usize,
    full_distance_upper: usize,
    full_near_guaranteed: bool,
}

fn polynomial(p: &[K], x: K) -> K {
    p.iter().rev().fold(K::ZERO, |a, &v| a * x + v)
}
fn solve(mut a: Vec<Vec<K>>) -> R<Vec<K>> {
    let n = a.len();
    ensure(
        a.iter().all(|r| r.len() == n + 1),
        "square interpolation shape",
    )?;
    for c in 0..n {
        let pivot = (c..n)
            .find(|&i| a[i][c] != K::ZERO)
            .ok_or("singular native message basis")?;
        a.swap(c, pivot);
        let inv = a[c][c].try_inv().ok_or("zero interpolation pivot")?;
        for j in c..=n {
            a[c][j] = a[c][j] * inv;
        }
        for i in 0..n {
            if i != c {
                let scale = a[i][c];
                for j in c..=n {
                    a[i][j] = a[i][j] + scale * a[c][j];
                }
            }
        }
    }
    Ok((0..n).map(|i| a[i][n]).collect())
}
fn message(poly: &[K], mu: u32, basis: PcsBasis) -> R<Vec<K>> {
    // Lagrange messages use the NATIVE k message positions, not the first k
    // observed positions. Confusing these would silently change the table.
    let k = 1usize << mu;
    let xs: Vec<_> = (0..k).map(|j| tower::point(mu, j as u64)).collect();
    let vals: Vec<_> = xs.iter().map(|&x| polynomial(poly, x)).collect();
    if basis == PcsBasis::Lagrange {
        return Ok(vals);
    }
    solve(
        xs.iter()
            .zip(vals)
            .map(|(&x, v)| {
                let mut r = tensor_row(x, mu);
                r.push(v);
                r
            })
            .collect(),
    )
}
fn encoded_row(table: &[K], p: &LigeritoParams, index: usize) -> Vec<K> {
    let (mu, nu) = p.dims[0];
    let width = 1usize << nu;
    let x = tower::point(mu + p.log_inv_rate, index as u64);
    let weights = match p.basis {
        PcsBasis::Lagrange => lagrange_row(x, mu),
        PcsBasis::Tensor => tensor_row(x, mu),
    };
    (0..width)
        .map(|c| {
            weights
                .iter()
                .enumerate()
                .fold(K::ZERO, |s, (i, &w)| s + w * table[i * width + c])
        })
        .collect()
}
// This sealed snapshot's row values and paths were reconstructed from a
// simulator-owned classical hash database. No fresh hash call is needed by
// this recovery path. Arbitrary external row openings use authenticated().
pub(super) fn recover_snapshot(
    p: &LigeritoParams,
    fixed: &super::merkle_prefix::FixedRows,
    errors: usize,
) -> R<(Vec<K>, usize, bool)> {
    p.validate()?;
    ensure(p.dims.len() == 1, "one snapshot geometry")?;
    let (mu, nu) = p.dims[0];
    let (height, width) = fixed.geometry();
    ensure(
        height == mu + p.log_inv_rate && width == 1usize << nu,
        "snapshot geometry mismatch",
    )?;
    let prefix = PrefixRows {
        p: p.clone(),
        rows: fixed.rows().clone(),
        n: 1usize << height,
        k: 1usize << mu,
        width,
    };
    let w = prefix.recover(errors)?;
    Ok((w.table, w.erased, w.full_near_guaranteed))
}
impl PrefixRows {
    fn authenticated(p: &LigeritoParams, root: &[u8; 32], openings: Vec<Opening>) -> R<Self> {
        p.validate()?;
        ensure(
            p.dims.len() == 1,
            "partial decoder expects one raw row-oracle geometry",
        )?;
        let (mu, nu) = p.dims[0];
        let n = 1usize << (mu + p.log_inv_rate);
        let k = 1usize << mu;
        let width = 1usize << nu;
        let mut rows = BTreeMap::new();
        for Opening { index, row, path } in openings {
            ensure(index < n && row.len() == width, "partial row geometry")?;
            ensure(
                path.len() == (mu + p.log_inv_rate) as usize,
                "partial path height",
            )?;
            ensure(
                verify_row(root, index, &bytes(&row), &path),
                "partial row authentication",
            )?;
            ensure(
                rows.insert(index, row).is_none(),
                "duplicate partial oracle position",
            )?;
        }
        Ok(Self {
            p: p.clone(),
            rows,
            n,
            k,
            width,
        })
    }
    fn compatible(&self, table: &[K], errors: usize) -> bool {
        if table.len() != self.k * self.width {
            return false;
        }
        self.rows
            .iter()
            .filter(|(&i, r)| **r != encoded_row(table, &self.p, i))
            .count()
            <= errors
    }
    fn recover(&self, errors: usize) -> R<Recovered> {
        let m = self.rows.len();
        ensure(
            errors <= m.saturating_sub(self.k) / 2 && m >= self.k,
            "insufficient prefix rows for unique error/erasure recovery",
        )?;
        let (mu, _) = self.p.dims[0];
        let xs: Vec<_> = self
            .rows
            .keys()
            .map(|&i| tower::point(mu + self.p.log_inv_rate, i as u64))
            .collect();
        let mut columns = Vec::new();
        for c in 0..self.width {
            let ys: Vec<_> = self.rows.values().map(|r| r[c]).collect();
            let mono = decoder::decode_column(&xs, &ys, self.k, errors)
                .ok_or("partial column outside decoding promise")?;
            columns.push(message(&mono, mu, self.p.basis)?);
        }
        let table: Vec<_> = (0..self.k * self.width)
            .map(|i| columns[i % self.width][i / self.width])
            .collect();
        let bad = self
            .rows
            .iter()
            .filter(|(&i, r)| **r != encoded_row(&table, &self.p, i))
            .count();
        ensure(
            bad <= errors,
            "partial column errors lack a shared row bound",
        )?;
        let erased = self.n - m;
        let full_distance_upper = bad + erased;
        Ok(Recovered {
            table,
            bad,
            erased,
            full_distance_upper,
            full_near_guaranteed: full_distance_upper <= (self.n - self.k) / 2,
        })
    }
}
fn opening(o: &Oracle, index: usize) -> Opening {
    let mut level: Vec<_> = o
        .rows
        .iter()
        .enumerate()
        .map(|(i, r)| merkle_leaf(i as u64, &bytes(r)))
        .collect();
    let mut at = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        path.push(level[at ^ 1]);
        at >>= 1;
        level = level
            .chunks_exact(2)
            .map(|c| merkle_node(&c[0], &c[1]))
            .collect();
    }
    Opening {
        index,
        row: o.rows[index].clone(),
        path,
    }
}
fn partial(o: &Oracle, p: &LigeritoParams, indices: &[usize]) -> R<PrefixRows> {
    PrefixRows::authenticated(
        p,
        &o.root(),
        indices.iter().map(|&i| opening(o, i)).collect(),
    )
}

pub(super) fn controls() -> (usize, usize) {
    let mut recovered = 0;
    let mut rejected = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        let p = LigeritoParams {
            dims: vec![(2, 1)],
            queries: 5,
            log_inv_rate: 2,
            basis,
        };
        let table: Vec<_> = (0..8).map(|i| K(17 + 37 * i)).collect();
        let mut noisy = Oracle::encoded(&table, &p, 0);
        for (i, row) in noisy.rows.iter_mut().take(2).enumerate() {
            for (c, x) in row.iter_mut().enumerate() {
                *x = *x + K((i + c + 1) as u128);
            }
        }
        let known = [0, 1, 4, 5, 6, 9, 10, 11]; // includes two corrupt rows; m=k+2e=8
        let fixed = partial(&noisy, &p, &known).unwrap();
        let w = fixed.recover(2).unwrap();
        assert_eq!(w.table, table);
        assert_eq!((w.bad, w.erased, w.full_distance_upper), (2, 8, 10));
        assert!(!w.full_near_guaranteed);
        assert!(fixed.compatible(&w.table, 2));
        recovered += 1;
        // A positive control for the stronger full-proximity conclusion:
        // every unknown position is charged as a possible bad row.
        let almost_all: Vec<_> = (0..16).filter(|&i| i != 14 && i != 15).collect();
        let safe = partial(&noisy, &p, &almost_all)
            .unwrap()
            .recover(4)
            .unwrap();
        assert_eq!(safe.table, table);
        assert_eq!((safe.bad, safe.erased, safe.full_distance_upper), (2, 2, 4));
        assert!(safe.full_near_guaranteed);
        recovered += 1;
        // The recovered witness remains compatible after each puncture, while
        // the unique-decoder promise need not remain true. These are different
        // assertions, both checked on real authenticated native rows.
        for cut in 0..known.len() {
            let indices: Vec<_> = known
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != cut)
                .map(|(_, &i)| i)
                .collect();
            let smaller = partial(&noisy, &p, &indices).unwrap();
            assert!(smaller.compatible(&w.table, 2));
            assert!(smaller.recover(2).is_err());
            rejected += 1;
        }
        let mut openings: Vec<_> = known.iter().map(|&i| opening(&noisy, i)).collect();
        openings[0].path[0][0] ^= 1;
        assert!(PrefixRows::authenticated(&p, &noisy.root(), openings).is_err());
        rejected += 1;
        let mut duplicate = known.to_vec();
        duplicate.push(known[0]);
        assert!(partial(&noisy, &p, &duplicate).is_err());
        rejected += 1;
        // Per-column decoding succeeds but their union has four bad rows >e.
        let mut separate = Oracle::encoded(&table, &p, 0);
        for row in &mut separate.rows[..2] {
            row[0] = row[0] + K::ONE;
        }
        for row in &mut separate.rows[2..4] {
            row[1] = row[1] + K::ONE;
        }
        assert!(partial(&separate, &p, &[0, 1, 2, 3, 4, 5, 6, 7])
            .unwrap()
            .recover(2)
            .is_err());
        rejected += 1;
        // An authenticated partial witness does not imply full proximity. This
        // far half-zero/half-one residual has a unique completion on the known
        // half, yet no full-oracle decode within the radius six.
        let mut far = Oracle::encoded(&table, &p, 0);
        for row in &mut far.rows[8..] {
            for x in row {
                *x = *x + K::ONE;
            }
        }
        assert!(decoder::extract_table(&far.rows, 2, 2, basis, 6).is_none());
        let part = partial(&far, &p, &[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
        let w = part.recover(0).unwrap();
        assert_eq!(w.table, table);
        assert_eq!((w.bad, w.erased), (0, 8));
        assert!(!w.full_near_guaranteed);
        recovered += 1;
        // Rank deficiency is witnessed by two distinct native RS codewords
        // agreeing on every defined row. Neither is a proof or a forgery.
        let indices = [1usize, 7, 11];
        let mut poly = vec![K::ONE];
        for &q in &indices {
            let x = tower::point(4, q as u64);
            let mut next = vec![K::ZERO; poly.len() + 1];
            for (j, &c) in poly.iter().enumerate() {
                next[j] = next[j] + c * x;
                next[j + 1] = next[j + 1] + c;
            }
            poly = next;
        }
        let delta = message(&poly, 2, basis).unwrap();
        let mut other = table.clone();
        for i in 0..4 {
            other[2 * i] = other[2 * i] + delta[i];
        }
        assert_ne!(other, table);
        let a = Oracle::encoded(&table, &p, 0);
        let b = Oracle::encoded(&other, &p, 0);
        for &q in &indices {
            assert_eq!(a.rows[q], b.rows[q]);
        }
        assert_ne!(a.root(), b.root());
        assert!(partial(&a, &p, &indices).unwrap().recover(0).is_err());
        rejected += 1;
        println!("PUNCTURE basis={basis:?} recovered=3 insufficient_or_inconsistent_rejected=12 compatible_after_each_erasure=8 full_proximity_inference=false");
    }
    (recovered, rejected)
}
