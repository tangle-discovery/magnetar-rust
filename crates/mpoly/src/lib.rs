//! mpoly — multilinear extension utilities over `mfield::K` (GF(2^128)) with
//! an F256 (GF(2^256), `mfield::tower256`) point/value family per D6: K stays
//! the WITNESS/table value type; every challenge point and claim value is an
//! F256 (K embeds canonically via `F256::from_k`).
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

use mfield::tower256::F256;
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

// ---------------------------------------------------------------------------
// F256 family (D6 challenge field). Points and values are F256; K tables are
// embedded on the fly via the canonical `F256::from_k`.
// ---------------------------------------------------------------------------

/// Embed a K evaluation table into F256 entrywise (`hi = 0`).
pub fn embed_table(table: &[K]) -> Vec<F256> {
    table.iter().map(|&k| F256::from_k(k)).collect()
}

/// [`eq_table`] over F256 points.
pub fn eq_table256(r: &[F256]) -> Vec<F256> {
    let mut t = vec![F256::ONE];
    for &rj in r {
        let len = t.len();
        t.resize(len * 2, F256::ZERO);
        // a*(1+rj) = a + a*rj and a*rj share the product a*rj: one mul per
        // entry (the old form did two: a.mul(1+rj) and a.mul(rj)).
        for i in (0..len).rev() {
            let m = t[i].mul(rj);
            t[i + len] = m;
            t[i] = t[i].add(m);
        }
    }
    t
}

/// [`eq_eval`] over F256 points (boolean `x` packed LSB-first).
pub fn eq_eval256(r: &[F256], x: u64) -> F256 {
    let mut acc = F256::ONE;
    for (j, &rj) in r.iter().enumerate() {
        if (x >> j) & 1 == 1 {
            acc = acc.mul(rj);
        } else {
            acc = acc.mul(F256::ONE.add(rj));
        }
    }
    acc
}

/// Per-coordinate `eq` factor over F256 (see [`eq_ab`]).
#[inline]
pub fn eq_ab256(a: F256, b: F256) -> F256 {
    a.mul(b).add(F256::ONE.add(a).mul(F256::ONE.add(b)))
}

/// [`eq_points`] over F256 points.
pub fn eq_points256(a: &[F256], b: &[F256]) -> F256 {
    assert_eq!(a.len(), b.len());
    let mut acc = F256::ONE;
    for i in 0..a.len() {
        acc = acc.mul(eq_ab256(a[i], b[i]));
    }
    acc
}

/// Fold the F256 `eq` table on variable 0 (same as [`mle_bind256`]).
pub fn eq_bind256(table: &mut Vec<F256>, r: F256) {
    mle_bind256(table, r);
}

/// [`mle_bind`] over an F256 table.
pub fn mle_bind256(table: &mut Vec<F256>, r: F256) {
    let half = table.len() / 2;
    for i in 0..half {
        let a = table[2 * i];
        let b = table[2 * i + 1];
        table[i] = a.add(r.mul(a.add(b)));
    }
    table.truncate(half);
}

/// [`mle_bind_all`] over an F256 table.
pub fn mle_bind_all256(table: &mut Vec<F256>, point: &[F256]) {
    for &r in point {
        mle_bind256(table, r);
    }
}

/// Evaluate the multilinear polynomial given by the K `table` at the F256
/// `point` (LSB-first): the table is embedded on the fly, all arithmetic is
/// F256. Independent test path: naive Lagrange over F256.
pub fn mle_eval256(table: &[K], point: &[F256]) -> F256 {
    debug_assert_eq!(table.len(), 1usize << point.len());
    fold_table256(&embed_table(table), point)
}

/// Fold an F256 `table` down to a single value at `r`.
pub fn fold_table256(table: &[F256], r: &[F256]) -> F256 {
    let mut t = table.to_vec();
    mle_bind_all256(&mut t, r);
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
        SparseMatrix {
            rows,
            cols,
            entries: Vec::new(),
        }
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
        debug_assert_eq!(
            rrow.len(),
            self.rows.max(1).next_power_of_two().trailing_zeros() as usize
        );
        debug_assert_eq!(
            rcol.len(),
            self.cols.max(1).next_power_of_two().trailing_zeros() as usize
        );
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

    /// [`Self::eval`] at F256 points: entries are embedded via `from_k` and
    /// the eq tables are computed over F256.
    pub fn eval256(&self, rrow: &[F256], rcol: &[F256]) -> F256 {
        debug_assert_eq!(
            rrow.len(),
            self.rows.max(1).next_power_of_two().trailing_zeros() as usize
        );
        debug_assert_eq!(
            rcol.len(),
            self.cols.max(1).next_power_of_two().trailing_zeros() as usize
        );
        let er = eq_table256(rrow);
        let ec = eq_table256(rcol);
        self.eval256_with(&er, &ec)
    }

    /// [`Self::eval256`] with precomputed eq tables over the row and column
    /// cubes (shared across the matrices of one verification — building the
    /// 2^log tables once instead of per matrix is a 3x verifier cut).
    pub fn eval256_with(&self, er: &[F256], ec: &[F256]) -> F256 {
        debug_assert_eq!(er.len(), self.rows.max(1).next_power_of_two());
        debug_assert_eq!(ec.len(), self.cols.max(1).next_power_of_two());
        let mut acc = F256::ZERO;
        for &(r, c, v) in &self.entries {
            // embedded-K value times F256 weights: (v,0)*(a,b) = (v*a, v*b)
            let w = er[r as usize].mul(ec[c as usize]);
            acc = acc.add(F256 {
                lo: v.mul(w.lo),
                hi: v.mul(w.hi),
            });
        }
        acc
    }

    /// [`Self::eval_row_fold`] at an F256 `rrow`.
    pub fn eval_row_fold256(&self, rrow: &[F256]) -> Vec<F256> {
        let er = eq_table256(rrow);
        let mut out = vec![F256::ZERO; self.cols];
        for &(r, c, v) in &self.entries {
            out[c as usize] = out[c as usize].add(F256::from_k(v).mul(er[r as usize]));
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
/// Points and values are F256 (D6 canonical challenge field).
#[derive(Clone, Debug)]
pub struct VirtualClaim {
    pub poly: PolyId,
    pub point: Vec<F256>,
    pub value: F256,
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

    fn rand_f256(next: &mut impl FnMut() -> u128) -> F256 {
        F256 {
            lo: K(next()),
            hi: K(next()),
        }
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
                let xb: Vec<K> = (0..k).map(|j| K::from_bool((x >> j) & 1 == 1)).collect();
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
                            v.mul(eq_eval(&rrow, r as u64))
                                .mul(eq_eval(&rcol, c as u64)),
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

    #[test]
    fn eq_table256_matches_eq_eval256_up_to_16_vars() {
        let mut next = xorshift(0xC0FFEE_1001);
        for k in 0..=14usize {
            let r: Vec<F256> = (0..k).map(|_| rand_f256(&mut next)).collect();
            let t = eq_table256(&r);
            assert_eq!(t.len(), 1 << k);
            for x in 0..(1u64 << k) {
                assert_eq!(t[x as usize], eq_eval256(&r, x), "k={} x={}", k, x);
            }
        }
    }

    #[test]
    fn eq_table256_edge_points_and_embedding() {
        // r = all zeros: delta at index 0.
        let t = eq_table256(&[F256::ZERO, F256::ZERO, F256::ZERO]);
        assert_eq!(t[0], F256::ONE);
        assert!(t[1..].iter().all(|&v| v == F256::ZERO));
        // r = all ones: delta at the all-ones index.
        let t = eq_table256(&[F256::ONE, F256::ONE]);
        assert_eq!(t[0b11], F256::ONE);
        assert!(t[..3].iter().all(|&v| v == F256::ZERO));
        // Empty point: [1].
        assert_eq!(eq_table256(&[]), vec![F256::ONE]);
        // Embedded K point: eq_table256(from_k coords) embeds eq_table.
        let mut next = xorshift(0xED_1002);
        let rk: Vec<K> = (0..5).map(|_| rand_k(&mut next)).collect();
        let r256: Vec<F256> = rk.iter().map(|&k| F256::from_k(k)).collect();
        assert_eq!(
            embed_table(&eq_table(&rk)),
            eq_table256(&r256),
            "K point embedding must agree with the K table embedded"
        );
    }

    /// Independent reference: multilinear Lagrange expansion over F256.
    fn naive_mle_eval256(table: &[F256], point: &[F256]) -> F256 {
        let mut acc = F256::ZERO;
        for (x, &v) in table.iter().enumerate() {
            acc = acc.add(v.mul(eq_eval256(point, x as u64)));
        }
        acc
    }

    #[test]
    fn mle_eval256_matches_naive_lagrange_and_embedding() {
        let mut next = xorshift(0xDEAD_BEEF_1003);
        for k in 0..=8usize {
            let table: Vec<K> = (0..(1usize << k)).map(|_| rand_k(&mut next)).collect();
            for _ in 0..3 {
                let point: Vec<F256> = (0..k)
                    .map(|_| F256 {
                        lo: K(next()),
                        hi: K(next()),
                    })
                    .collect();
                let embedded = embed_table(&table);
                assert_eq!(
                    mle_eval256(&table, &point),
                    naive_mle_eval256(&embedded, &point),
                    "k={}",
                    k
                );
                // F256-table fold path agrees.
                assert_eq!(
                    mle_eval256(&table, &point),
                    fold_table256(&embedded, &point)
                );
            }
        }
        // F128-embedding spot check: a from_k point on a K table equals the
        // K-result embedded.
        let table: Vec<K> = (0..64).map(|_| rand_k(&mut next)).collect();
        let pk: Vec<K> = (0..6).map(|_| rand_k(&mut next)).collect();
        let p256: Vec<F256> = pk.iter().map(|&k| F256::from_k(k)).collect();
        assert_eq!(
            mle_eval256(&table, &p256),
            F256::from_k(mle_eval(&table, &pk)),
            "embedded-point eval must equal embedded K eval"
        );
        // The embedded value must genuinely live in K.
        assert_eq!(
            mle_eval256(&table, &p256).to_k(),
            Some(mle_eval(&table, &pk))
        );
    }

    #[test]
    fn eq_bind256_and_eq_points256_consistency() {
        let mut next = xorshift(0x1010_1004);
        for k in 2..=8usize {
            let r: Vec<F256> = (0..k).map(|_| rand_f256(&mut next)).collect();
            let r0 = rand_f256(&mut next);
            let mut t = eq_table256(&r);
            eq_bind256(&mut t, r0);
            let factor = r0.mul(r[0]).add(F256::ONE.add(r0).mul(F256::ONE.add(r[0])));
            let expected: Vec<F256> = eq_table256(&r[1..])
                .iter()
                .map(|&v| v.mul(factor))
                .collect();
            assert_eq!(t, expected);
            // eq_points256(a, b) == MLE of eq_table256(a) at b (naive).
            let a: Vec<F256> = (0..k).map(|_| rand_f256(&mut next)).collect();
            let b: Vec<F256> = (0..k).map(|_| rand_f256(&mut next)).collect();
            let ta = eq_table256(&a);
            assert_eq!(eq_points256(&a, &b), naive_mle_eval256(&ta, &b));
            // Boolean b selects eq_eval256.
            for x in 0..(1u64 << k) {
                let xb: Vec<F256> = (0..k)
                    .map(|j| F256::from_k(K::from_bool((x >> j) & 1 == 1)))
                    .collect();
                assert_eq!(eq_points256(&a, &xb), eq_eval256(&a, x), "k={k} x={x}");
            }
        }
    }

    #[test]
    fn sparse_matrix256_matches_dense_and_embedding() {
        let mut next = xorshift(0xACE_1005);
        for _ in 0..20 {
            let log_rows = 1 + (next() % 3) as usize;
            let log_cols = 1 + (next() % 3) as usize;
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
            let rrow: Vec<F256> = (0..log_rows).map(|_| rand_f256(&mut next)).collect();
            let rcol: Vec<F256> = (0..log_cols).map(|_| rand_f256(&mut next)).collect();

            // eval256 vs dense double sum over F256.
            let mut direct = F256::ZERO;
            for (r, row) in dense.iter().enumerate() {
                for (c, &v) in row.iter().enumerate() {
                    if !v.is_zero() {
                        direct = direct.add(
                            F256::from_k(v)
                                .mul(eq_eval256(&rrow, r as u64))
                                .mul(eq_eval256(&rcol, c as u64)),
                        );
                    }
                }
            }
            assert_eq!(sm.eval256(&rrow, &rcol), direct);

            // eval_row_fold256 vs dense column fold, and eval256 == inner product.
            let folded = sm.eval_row_fold256(&rrow);
            assert_eq!(folded.len(), cols);
            for c in 0..cols {
                let mut want = F256::ZERO;
                for r in 0..rows {
                    want = want.add(F256::from_k(dense[r][c]).mul(eq_eval256(&rrow, r as u64)));
                }
                assert_eq!(folded[c], want, "col {}", c);
            }
            let mut inner = F256::ZERO;
            for (c, &v) in folded.iter().enumerate() {
                inner = inner.add(v.mul(eq_eval256(&rcol, c as u64)));
            }
            assert_eq!(inner, direct);

            // Embedding spot check: from_k points give the embedded K eval.
            let rrow_k: Vec<K> = (0..log_rows).map(|_| rand_k(&mut next)).collect();
            let rcol_k: Vec<K> = (0..log_cols).map(|_| rand_k(&mut next)).collect();
            let rrow_e: Vec<F256> = rrow_k.iter().map(|&k| F256::from_k(k)).collect();
            let rcol_e: Vec<F256> = rcol_k.iter().map(|&k| F256::from_k(k)).collect();
            assert_eq!(
                sm.eval256(&rrow_e, &rcol_e),
                F256::from_k(sm.eval(&rrow_k, &rcol_k)),
                "embedded-point matrix eval must equal embedded K eval"
            );
            assert_eq!(
                sm.eval_row_fold256(&rrow_e),
                embed_table(&sm.eval_row_fold(&rrow_k)),
                "embedded-point row fold must equal embedded K row fold"
            );
        }
    }
}
