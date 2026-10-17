//! mpoly — multilinear extension utilities over `mfield::K` (GF(2^128)).
//!
//! Table layout (binding, per docs/core-contracts.md):
//! - an evaluation table `t: Vec<K>` of length `2^v` represents a multilinear
//!   polynomial in v variables; variable 0 is the LEAST significant bit of the
//!   index;
//! - binding variable 0: `t'[i] = t[2i] * (1 - r) + t[2i+1] * r` (in
//!   characteristic 2, `1 - r = 1 + r`, so the fold is `t[2i] + r*(t[2i] +
//!   t[2i+1])` — algebraically identical, exact field arithmetic);
//! - sum-check rounds proceed variable 0 (LSB) first.
//!
//! All operations are exact; single- and multi-threaded callers get identical
//! bits because these routines are single-threaded (see msumcheck::parallel
//! for deterministic parallel folding).

use mfield::K;

/// `eq` table over the boolean cube: `table[x] = PROD_j (x_j ? r_j : 1 - r_j)`
/// with variable 0 = LSB of `x`. Length `2^r.len()`; empty `r` gives `[ONE]`.
pub fn eq_table(r: &[K]) -> Vec<K> {
    let mut t = vec![K::ONE];
    for &rj in r {
        let len = t.len();
        t.resize(len * 2, K::ZERO);
        let one_minus = K::ONE.add(rj); // 1 - rj in characteristic 2
        // Variable j occupies bit j of the index: the old table (variables
        // 0..j-1 in the low bits) is scaled by (1 - r_j) in place, and a copy
        // shifted up by `len` (bit j set) is scaled by r_j. Reverse order so
        // reads of t[i] precede the in-place write.
        for i in (0..len).rev() {
            let a = t[i];
            t[i] = a.mul(one_minus);
            t[i + len] = a.mul(rj);
        }
    }
    t
}

/// `eq(r, x)` for boolean `x` packed in the low `r.len()` bits of a `u64`
/// (bit j = variable j, LSB first).
pub fn eq_eval(r: &[K], x: u64) -> K {
    let mut acc = K::ONE;
    for (j, &rj) in r.iter().enumerate() {
        if (x >> j) & 1 == 1 {
            acc = acc.mul(rj);
        } else {
            acc = acc.mul(K::ONE.add(rj));
        }
    }
    acc
}

/// Per-coordinate `eq` factor: `a*b + (1-a)*(1-b)` (characteristic 2, so
/// `1 - a == 1 + a` and the body is exact field arithmetic).
#[inline]
pub fn eq_ab(a: K, b: K) -> K {
    a.mul(b).add(K::ONE.add(a).mul(K::ONE.add(b)))
}

/// `eq(a, b)` for two field points of equal length: the product of
/// per-coordinate [`eq_ab`] factors. At a Boolean `b` this is `eq_eval(a, x)`
/// for the packed index `x` (bit j = variable j, LSB first).
pub fn eq_points(a: &[K], b: &[K]) -> K {
    assert_eq!(a.len(), b.len());
    let mut acc = K::ONE;
    for i in 0..a.len() {
        acc = acc.mul(eq_ab(a[i], b[i]));
    }
    acc
}

/// Fold the `eq` table on variable 0 (same operation as [`mle_bind`]).
pub fn eq_bind(table: &mut Vec<K>, r: K) {
    mle_bind(table, r);
}

/// In-place fold of variable 0: `t'[i] = t[2i] * (1 - r) + t[2i+1] * r`,
/// result length halves. Writes trail reads, so ascending order is safe.
pub fn mle_bind(table: &mut Vec<K>, r: K) {
    let half = table.len() / 2;
    for i in 0..half {
        let a = table[2 * i];
        let b = table[2 * i + 1];
        table[i] = a.add(r.mul(a.add(b)));
    }
    table.truncate(half);
}

/// Bind all variables, point LSB-first (`point[0]` binds variable 0 first).
pub fn mle_bind_all(table: &mut Vec<K>, point: &[K]) {
    for &r in point {
        mle_bind(table, r);
    }
}

/// Evaluate the multilinear polynomial given by `table` at `point`
/// (LSB-first). Independent path from the naive Lagrange expansion used in
/// tests: this folds the table, tests expand over the cube with `eq_eval`.
pub fn mle_eval(table: &[K], point: &[K]) -> K {
    debug_assert_eq!(table.len(), 1usize << point.len());
    fold_table(table, point)
}

/// Fold `table` down to a single value at `r` (contract body).
pub fn fold_table(table: &[K], r: &[K]) -> K {
    let mut t = table.to_vec();
    mle_bind_all(&mut t, r);
    t[0]
}

/// Sparse matrix as a linear-map tensor: entries sorted by `(row, col)`.
#[derive(Clone, Debug, Default)]
pub struct SparseMatrix {
    pub rows: usize,
    pub cols: usize,
    pub entries: Vec<(u32, u32, K)>,
}

impl SparseMatrix {
    pub fn zero(rows: usize, cols: usize) -> Self {
        SparseMatrix { rows, cols, entries: Vec::new() }
    }

    /// Build from unsorted entries `(row, col, value)`; panics on
    /// out-of-range indices. Duplicate coordinates accumulate; the result
    /// keeps entries sorted by `(row, col)` (same as [`SparseMatrix::zero`]
    /// plus [`SparseMatrix::add`] in order).
    pub fn from_entries(rows: usize, cols: usize, entries: Vec<(u32, u32, K)>) -> Self {
        for &(r, c, _) in &entries {
            assert!((r as usize) < rows, "row out of range");
            assert!((c as usize) < cols, "col out of range");
        }
        let mut m = SparseMatrix::zero(rows, cols);
        for (r, c, v) in entries {
            m.add(r, c, v);
        }
        m
    }

    /// Add `v` at `(r, c)`; duplicate coordinates accumulate. Keeps entries
    /// sorted by `(row, col)` via binary search.
    pub fn add(&mut self, r: u32, c: u32, v: K) {
        debug_assert!((r as usize) < self.rows && (c as usize) < self.cols);
        match self.entries.binary_search_by_key(&(r, c), |e| (e.0, e.1)) {
            Ok(i) => self.entries[i].2 = self.entries[i].2.add(v),
            Err(i) => self.entries.insert(i, (r, c, v)),
        }
    }

    /// `M(rrow, rcol) = sum over nnz of v * eq(rrow, row) * eq(rcol, col)`.
    /// The eq tables are computed once and indexed per entry (bit-identical
    /// to per-entry `eq_eval`, which they equal at Boolean points).
    pub fn eval(&self, rrow: &[K], rcol: &[K]) -> K {
        debug_assert_eq!(rrow.len(), self.rows.max(1).next_power_of_two().trailing_zeros() as usize);
        debug_assert_eq!(rcol.len(), self.cols.max(1).next_power_of_two().trailing_zeros() as usize);
        let er = eq_table(rrow);
        let ec = eq_table(rcol);
        let mut acc = K::ZERO;
        for &(r, c, v) in &self.entries {
            acc = acc.add(v.mul(er[r as usize]).mul(ec[c as usize]));
        }
        acc
    }

    /// Folded column vector `vcol[c] = M(rrow, e_c)`: length `cols`.
    /// Same eq-table lookup trick as [`Self::eval`].
    pub fn eval_row_fold(&self, rrow: &[K]) -> Vec<K> {
        let er = eq_table(rrow);
        let mut out = vec![K::ZERO; self.cols];
        for &(r, c, v) in &self.entries {
            out[c as usize] = out[c as usize].add(v.mul(er[r as usize]));
        }
        out
    }

    /// Dense multiply: `M*z` for `z` of length `cols`.
    pub fn matvec(&self, z: &[K]) -> Vec<K> {
        assert_eq!(z.len(), self.cols);
        let mut out = vec![K::ZERO; self.rows];
        for &(r, c, v) in &self.entries {
            out[r as usize] = out[r as usize].add(v.mul(z[c as usize]));
        }
        out
    }

    /// Number of stored (accumulated) entries.
    pub fn nnz(&self) -> usize {
        self.entries.len()
    }
}

/// A claim that polynomial `poly` evaluates to `value` at `point`.
#[derive(Clone, Debug)]
pub struct VirtualClaim {
    pub poly: PolyId,
    pub point: Vec<K>,
    pub value: K,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PolyId {
    Segment(u32), // [DIV-note] marith::layout will map SegId -> u32
    Aux(u32),
    MosaicG(u32),
    Rom(u32),
    Ram0,
    Packed(u32),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed-seed xorshift128+ style generator (deterministic across runs).
    fn xorshift(mut s: u128) -> impl FnMut() -> u128 {
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    fn rand_k(next: &mut impl FnMut() -> u128) -> K {
        K(next())
    }

    #[test]
    fn eq_table_matches_eq_eval_up_to_16_vars() {
        let mut next = xorshift(0xC0FFEE_0001);
        for k in 0..=16usize {
            let r: Vec<K> = (0..k).map(|_| rand_k(&mut next)).collect();
            let t = eq_table(&r);
            assert_eq!(t.len(), 1 << k);
            for x in 0..(1u64 << k) {
                assert_eq!(t[x as usize], eq_eval(&r, x), "k={} x={}", k, x);
            }
        }
    }

    #[test]
    fn eq_table_edge_points() {
        // r = all zeros: eq(x) = 1 iff x = 0 (delta at index 0).
        let t = eq_table(&[K::ZERO, K::ZERO, K::ZERO]);
        assert_eq!(t[0], K::ONE);
        assert!(t[1..].iter().all(|&v| v == K::ZERO));
        // r = all ones: eq(x) = 1 iff x = all-ones.
        let t = eq_table(&[K::ONE, K::ONE]);
        assert_eq!(t[0b00], K::ZERO);
        assert_eq!(t[0b01], K::ZERO);
        assert_eq!(t[0b10], K::ZERO);
        assert_eq!(t[0b11], K::ONE);
        // Empty point: table [1].
        assert_eq!(eq_table(&[]), vec![K::ONE]);
        // Single variable hand check: [1-r, r].
        let r = K(0x1234_5678_9abc_def0_fedc_ba98_7654_3210u128);
        assert_eq!(eq_table(&[r]), vec![K::ONE.add(r), r]);
    }

    /// Independent reference: multilinear Lagrange expansion over the cube.
    fn naive_mle_eval(table: &[K], point: &[K]) -> K {
        let mut acc = K::ZERO;
        for (x, &v) in table.iter().enumerate() {
            acc = acc.add(v.mul(eq_eval(point, x as u64)));
        }
        acc
    }

    #[test]
    fn eq_ab_and_eq_points_match_eq_table_and_eq_eval() {
        let mut next = xorshift(0x0BE5_0007);
        for k in 0..=6usize {
            let a: Vec<K> = (0..k).map(|_| rand_k(&mut next)).collect();
            let b: Vec<K> = (0..k).map(|_| rand_k(&mut next)).collect();
            // eq_points(a, b) == MLE of eq_table(a) at b (naive Lagrange).
            let ta = eq_table(&a);
            assert_eq!(eq_points(&a, &b), naive_mle_eval(&ta, &b), "k={k}");
            // Per-coordinate factor at Boolean b_j selects (1-a_j) / a_j.
            if k > 0 {
                assert_eq!(eq_ab(a[0], K::from_bool(false)), K::ONE.add(a[0]));
                assert_eq!(eq_ab(a[0], K::from_bool(true)), a[0]);
            }
            // Boolean points: eq_points(a, x) == eq_eval(a, x) packed LSB-first.
            for x in 0..(1u64 << k) {
                let xb: Vec<K> = (0..k)
                    .map(|j| K::from_bool((x >> j) & 1 == 1))
                    .collect();
                assert_eq!(eq_points(&a, &xb), eq_eval(&a, x), "k={k} x={x}");
            }
        }
    }

    #[test]
    fn from_entries_matches_add_sequence_and_matvec_dense() {
        let mut next = xorshift(0xFACE_0008);
        for _ in 0..20 {
            let rows = 1usize << (1 + (next() % 3) as usize);
            let cols = 1usize << (1 + (next() % 3) as usize);
            let nnz = (next() % 30) as usize;
            let mut entries = Vec::with_capacity(nnz);
            for _ in 0..nnz {
                let r = (next() % rows as u128) as u32;
                let c = (next() % cols as u128) as u32;
                entries.push((r, c, rand_k(&mut next)));
            }
            // from_entries == zero + add in the same order.
            let mut want = SparseMatrix::zero(rows, cols);
            for &(r, c, v) in &entries {
                want.add(r, c, v);
            }
            let m = SparseMatrix::from_entries(rows, cols, entries);
            assert_eq!(m.rows, rows);
            assert_eq!(m.cols, cols);
            assert_eq!(m.entries, want.entries);
            // Entries stay sorted; nnz counts stored entries.
            let mut sorted = m.entries.clone();
            sorted.sort_by_key(|e| (e.0, e.1));
            assert_eq!(m.entries, sorted);
            assert_eq!(m.nnz(), m.entries.len());
            // matvec vs dense multiply.
            let z: Vec<K> = (0..cols).map(|_| rand_k(&mut next)).collect();
            let mut dense = vec![vec![K::ZERO; cols]; rows];
            for &(r, c, v) in &m.entries {
                dense[r as usize][c as usize] = dense[r as usize][c as usize].add(v);
            }
            let mz = m.matvec(&z);
            for r in 0..rows {
                let mut row = K::ZERO;
                for c in 0..cols {
                    row = row.add(dense[r][c].mul(z[c]));
                }
                assert_eq!(mz[r], row, "row {r}");
            }
        }
    }

    #[test]
    fn mle_eval_matches_naive_lagrange_up_to_10_vars() {
        let mut next = xorshift(0xDEAD_BEEF_0002);
        for k in 0..=10usize {
            let table: Vec<K> = (0..(1usize << k)).map(|_| rand_k(&mut next)).collect();
            for _ in 0..3 {
                let point: Vec<K> = (0..k).map(|_| rand_k(&mut next)).collect();
                assert_eq!(
                    mle_eval(&table, &point),
                    naive_mle_eval(&table, &point),
                    "k={}",
                    k
                );
            }
        }
    }

    #[test]
    fn mle_bind_consistent_with_mle_eval() {
        let mut next = xorshift(0x5EED_0003);
        for k in 1..=10usize {
            let table: Vec<K> = (0..(1usize << k)).map(|_| rand_k(&mut next)).collect();
            let point: Vec<K> = (0..k).map(|_| rand_k(&mut next)).collect();
            let mut bound = table.clone();
            mle_bind(&mut bound, point[0]);
            assert_eq!(bound.len(), 1 << (k - 1));
            assert_eq!(mle_eval(&bound, &point[1..]), mle_eval(&table, &point));
            // Full bind reaches the same value.
            let mut all = table.clone();
            mle_bind_all(&mut all, &point);
            assert_eq!(all.len(), 1);
            assert_eq!(all[0], mle_eval(&table, &point));
            assert_eq!(fold_table(&table, &point), mle_eval(&table, &point));
        }
    }

    #[test]
    fn bind_layout_sanity() {
        let mut next = xorshift(0xBEEF_0004);
        let table: Vec<K> = (0..64).map(|_| rand_k(&mut next)).collect();
        // r = 0 keeps even-index entries; r = 1 keeps odd-index entries.
        let mut t = table.clone();
        mle_bind(&mut t, K::ZERO);
        assert_eq!(t, (0..32).map(|i| table[2 * i]).collect::<Vec<_>>());
        let mut t = table.clone();
        mle_bind(&mut t, K::ONE);
        assert_eq!(t, (0..32).map(|i| table[2 * i + 1]).collect::<Vec<_>>());
        // eq_bind performs the same fold.
        let mut a = table.clone();
        let mut b = table.clone();
        let r = rand_k(&mut next);
        eq_bind(&mut a, r);
        mle_bind(&mut b, r);
        assert_eq!(a, b);
    }

    #[test]
    fn eq_bind_folds_the_eq_multilinear() {
        let mut next = xorshift(0x1010_0005);
        for k in 2..=8usize {
            let r: Vec<K> = (0..k).map(|_| rand_k(&mut next)).collect();
            let r0 = rand_k(&mut next);
            let mut t = eq_table(&r);
            eq_bind(&mut t, r0);
            // Binding variable 0 at r0 multiplies by the x0-bilinear factor.
            let factor = r0.mul(r[0]).add(K::ONE.add(r0).mul(K::ONE.add(r[0])));
            let expected: Vec<K> = eq_table(&r[1..]).iter().map(|&v| v.mul(factor)).collect();
            assert_eq!(t, expected);
        }
    }

    #[test]
    fn sparse_matrix_matches_dense() {
        let mut next = xorshift(0xACE_0006);
        for _ in 0..20 {
            let log_rows = 1 + (next() % 4) as usize; // 2..16 rows
            let log_cols = 1 + (next() % 4) as usize;
            let (rows, cols) = (1usize << log_rows, 1usize << log_cols);
            let mut sm = SparseMatrix::zero(rows, cols);
            let mut dense = vec![vec![K::ZERO; cols]; rows];
            let nnz = (next() % 40) as usize;
            for _ in 0..nnz {
                let r = (next() % rows as u128) as u32;
                let c = (next() % cols as u128) as u32;
                let v = rand_k(&mut next);
                sm.add(r, c, v);
                dense[r as usize][c as usize] = dense[r as usize][c as usize].add(v);
            }
            let rrow: Vec<K> = (0..log_rows).map(|_| rand_k(&mut next)).collect();
            let rcol: Vec<K> = (0..log_cols).map(|_| rand_k(&mut next)).collect();

            // eval vs dense double sum.
            let mut direct = K::ZERO;
            for (r, row) in dense.iter().enumerate() {
                for (c, &v) in row.iter().enumerate() {
                    if !v.is_zero() {
                        direct = direct.add(
                            v.mul(eq_eval(&rrow, r as u64)).mul(eq_eval(&rcol, c as u64)),
                        );
                    }
                }
            }
            assert_eq!(sm.eval(&rrow, &rcol), direct);

            // eval_row_fold vs dense column fold, and eval == <folded, eq(rcol)>.
            let folded = sm.eval_row_fold(&rrow);
            assert_eq!(folded.len(), cols);
            for c in 0..cols {
                let mut want = K::ZERO;
                for r in 0..rows {
                    want = want.add(dense[r][c].mul(eq_eval(&rrow, r as u64)));
                }
                assert_eq!(folded[c], want, "col {}", c);
            }
            let mut inner = K::ZERO;
            for (c, &v) in folded.iter().enumerate() {
                inner = inner.add(v.mul(eq_eval(&rcol, c as u64)));
            }
            assert_eq!(inner, direct);

            // Entries stay sorted.
            let mut sorted = sm.entries.clone();
            sorted.sort_by_key(|e| (e.0, e.1));
            assert_eq!(sm.entries, sorted);
        }
    }
}

// ---------------------------------------------------------------------------
// F256 challenge-point variants (D6): witness tables stay K-valued; points,
// challenges, and evaluation results are GF(2^256).
// ---------------------------------------------------------------------------

use mfield::tower256::F256;

/// eq table over an F256 point: table[x] = prod_j (x_j ? r_j : 1 - r_j),
/// values in F256, var0 = LSB, len 2^r.len().
pub fn eq_table256(r: &[F256]) -> Vec<F256> {
    let mut table = vec![F256::ONE];
    for &rj in r {
        let mut next = Vec::with_capacity(table.len() * 2);
        for &v in &table {
            next.push(v * (F256::ONE - rj));
        }
        for &v in &table {
            next.push(v * rj);
        }
        table = next;
    }
    table
}

/// eq(r, x) for Boolean x (bit j of the u64), F256 point.
pub fn eq_eval256(r: &[F256], x: u64) -> F256 {
    let mut acc = F256::ONE;
    for (j, &rj) in r.iter().enumerate() {
        if j < 64 {
            acc = acc * ((x >> j) & 1).select256(rj);
        } else {
            // points longer than 64 bits: callers pass x via eq_table256
            break;
        }
    }
    acc
}

trait Select256 {
    fn select256(self, r: F256) -> F256;
}
impl Select256 for u64 {
    fn select256(self, r: F256) -> F256 {
        if self & 1 == 1 {
            r
        } else {
            F256::ONE - r
        }
    }
}

/// Bind variable 0 of an F256 eq/table: t'[i] = t[2i]*(1-r) + t[2i+1]*r.
pub fn eq_bind256(table: &mut Vec<F256>, r: F256) {
    let n = table.len() / 2;
    for i in 0..n {
        let a = table[2 * i] * (F256::ONE - r);
        let b = table[2 * i + 1] * r;
        table[i] = a + b;
    }
    table.truncate(n);
}

/// MLE of a K-valued table at an F256 point (embeds entries on the fly).
pub fn mle_eval256(table: &[K], point: &[F256]) -> F256 {
    let mut acc = vec![F256::ZERO; table.len()];
    for (a, &k) in acc.iter_mut().zip(table.iter()) {
        *a = F256::from_k(k);
    }
    for rj in point {
        let n = acc.len() / 2;
        for i in 0..n {
            acc[i] = acc[2 * i] * (F256::ONE - *rj) + acc[2 * i + 1] * *rj;
        }
        acc.truncate(n);
    }
    acc[0]
}

/// In-place bind of a K-valued table by an F256 challenge (result F256).
pub fn mle_bind256(table: &mut Vec<F256>, r: F256) {
    let n = table.len() / 2;
    for i in 0..n {
        table[i] = table[2 * i] * (F256::ONE - r) + table[2 * i + 1] * r;
    }
    table.truncate(n);
}

impl SparseMatrix {
    /// MLE of the matrix (entries embedded) at F256 points.
    pub fn eval256(&self, rrow: &[F256], rcol: &[F256]) -> F256 {
        self.entries
            .iter()
            .map(|&(r, c, v)| {
                F256::from_k(v)
                    * eq_eval256(rrow, r as u64)
                    * eq_eval256(rcol, c as u64)
            })
            .fold(F256::ZERO, |a, b| a + b)
    }

    /// Folded column vector at an F256 row point: out[c] = M(rrow, e_c).
    pub fn eval_row_fold256(&self, rrow: &[F256]) -> Vec<F256> {
        let mut out = vec![F256::ZERO; self.cols];
        for &(r, c, v) in &self.entries {
            out[c as usize] = out[c as usize] + F256::from_k(v) * eq_eval256(rrow, r as u64);
        }
        out
    }
}

#[cfg(test)]
mod f256_tests {
    use super::*;

    fn rng() -> impl FnMut() -> K {
        let mut s = 0xABCDEF01u128;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            K(s)
        }
    }

    fn rng256() -> impl FnMut() -> F256 {
        let mut n = rng();
        move || F256 { lo: n(), hi: n() }
    }

    #[test]
    fn eq_table256_matches_eq_eval256() {
        let mut n = rng256();
        for vars in 1..9 {
            let r: Vec<F256> = (0..vars).map(|_| n()).collect();
            let t = eq_table256(&r);
            assert_eq!(t.len(), 1 << vars);
            for x in 0..(1u64 << vars.min(16)) {
                assert_eq!(t[x as usize], eq_eval256(&r, x), "vars {vars} x {x}");
            }
        }
    }

    #[test]
    fn eq_table256_sums_to_one() {
        let mut n = rng256();
        let r: Vec<F256> = (0..8).map(|_| n()).collect();
        let t = eq_table256(&r);
        let s = t.iter().fold(F256::ZERO, |a, b| a + *b);
        assert_eq!(s, F256::ONE);
    }

    #[test]
    fn mle_eval256_matches_naive() {
        let mut n = rng();
        for vars in 1..9 {
            let table: Vec<K> = (0..(1usize << vars)).map(|_| n()).collect();
            let pt: Vec<F256> = (0..vars).map(|_| F256::from_k(n())).collect();
            // naive: sum over cube of table[x]*eq(pt, x)
            let mut acc = F256::ZERO;
            for x in 0..(1usize << vars) {
                let mut e = F256::ONE;
                for (j, &p) in pt.iter().enumerate() {
                    let bit = ((x >> j) & 1) as u64;
                    e = e * bit.select256(p);
                }
                acc = acc + F256::from_k(table[x]) * e;
            }
            assert_eq!(mle_eval256(&table, &pt), acc, "vars {vars}");
        }
    }

    #[test]
    fn sparse_eval256_matches_dense_fold() {
        let mut n = rng();
        let mut m = SparseMatrix::zero(8, 8);
        for _ in 0..24 {
            let r = (n().0 % 8) as u32;
            let c = (n().0 % 8) as u32;
            m.add(r, c, n());
        }
        let rrow: Vec<F256> = (0..3).map(|_| F256::from_k(n())).collect();
        let rcol: Vec<F256> = (0..3).map(|_| F256::from_k(n())).collect();
        let folded = m.eval_row_fold256(&rrow);
        let dense: F256 = folded
            .iter()
            .enumerate()
            .map(|(c, &v)| v * eq_eval256(&rcol, c as u64))
            .fold(F256::ZERO, |a, b| a + b);
        assert_eq!(m.eval256(&rrow, &rcol), dense);
    }
}
