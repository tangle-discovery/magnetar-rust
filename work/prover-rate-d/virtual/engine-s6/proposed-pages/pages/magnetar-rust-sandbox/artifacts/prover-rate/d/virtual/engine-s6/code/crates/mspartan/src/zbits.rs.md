```rust
//! Bit-packed witness storage and the LAZY Virtual-Spartan z view.
//!
//! The paper's Virtual Spartan never materializes the per-instance z
//! tables: z_u = (w_u, 1, x) is a bit-witness row plus the PUBLIC suffix
//! (1, x) that is uniform across all q instances. The old implementation
//! built `z: Vec<Vec<K>>` (q*m*16 B — 16 GiB at T=2^16, m=2^14), copied it
//! TWICE into the sparse-outer engines, and re-materialized half-size
//! F256 tables on every instance bind. This module replaces all of that:
//!
//! - [`WitnessBits`] packs the q x w_vars witness bits at 1 bit/column
//!   (128 rows per u128 word). It carries the `iter()` surface of the old
//!   `Vec<Vec<K>>` rows (rows iterate, rows' entries iterate as K 0/1) so
//!   downstream consumers (`sys.w_rows.iter().map(|r| r.iter()...)` in
//!   c3/memstages/pcs/stage-bench) compile unchanged.
//! - [`ZLazy`] is the z view the sparse-outer engine streams: after k
//!   instance binds the folded table entry is
//!     z_view(u', y) = sum_j eq(r_1..k, j) * z_orig(u'*2^k + j, y),
//!   computed on demand from the bits (masked XOR: fold-of-bits), in
//!   bounded chunks — the engine never holds more than one chunk. The
//!   suffix columns are a fixed point of the instance fold in char 2
//!   (pair(v, v) = v + c*(v+v) = v), so they are held once, never folded.

use crate::r1cs::R1cs;
use mfield::tower256::F256;
use mfield::K;
use mpoly::eq_table256;

// ===========================================================================
// WitnessBits
// ===========================================================================

/// Bit-packed witness table: `rows` instances x `w_vars` bits, LSB-first
/// within each u128 word, `row_words` words per row.
#[derive(Clone, Debug, Default)]
pub struct WitnessBits {
    words: Vec<u128>,
    row_words: usize,
    rows: usize,
    w_vars: usize,
}

/// Borrowed row of a [`WitnessBits`]: exposes `iter()` yielding the row's
/// bits as K 0/1 (the old `Vec<Vec<K>>` surface).
#[derive(Clone, Copy)]
pub struct WitnessRow<'a> {
    bits: &'a WitnessBits,
    u: usize,
}

impl<'a> WitnessRow<'a> {
    pub fn iter(&self) -> impl Iterator<Item = K> + 'a {
        let (bits, u) = (self.bits, self.u);
        (0..bits.w_vars).map(move |j| K(bits.bit(u, j) as u128))
    }

    pub fn len(&self) -> usize {
        self.bits.w_vars
    }

    pub fn is_empty(&self) -> bool {
        self.bits.w_vars == 0
    }
}

pub struct WitnessIter<'a> {
    bits: &'a WitnessBits,
    u: usize,
}

impl<'a> Iterator for WitnessIter<'a> {
    type Item = WitnessRow<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.u >= self.bits.rows {
            return None;
        }
        let r = WitnessRow {
            bits: self.bits,
            u: self.u,
        };
        self.u += 1;
        Some(r)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.bits.rows - self.u.min(self.bits.rows);
        (n, Some(n))
    }
}

impl<'a> ExactSizeIterator for WitnessIter<'a> {}

impl WitnessBits {
    pub fn new(rows: usize, w_vars: usize) -> Self {
        let row_words = w_vars.div_ceil(128);
        Self {
            words: vec![0u128; rows * row_words],
            row_words,
            rows,
            w_vars,
        }
    }

    /// From u8 bit rows (guest trace convention), zero-padding/truncating
    /// each row to exactly `w_vars` columns.
    pub fn from_bits(rows: &[Vec<u8>], w_vars: usize) -> Self {
        let mut out = Self::new(rows.len(), w_vars);
        for (u, r) in rows.iter().enumerate() {
            let base = u * out.row_words;
            for (j, &b) in r.iter().enumerate().take(w_vars) {
                if b & 1 == 1 {
                    out.words[base + j / 128] |= 1u128 << (j % 128);
                }
            }
        }
        out
    }

    /// [scale-memory DIET#6] from an already-packed table (marith's
    /// `PackedBits::into_parts`): the trace emitter packs at emission, so
    /// the words move in with ZERO repacking. Layout must be the packing
    /// `from_bits` produces (pinned by from_packed_matches_from_bits).
    pub fn from_packed(words: Vec<u128>, row_words: usize, rows: usize, w_vars: usize) -> Self {
        debug_assert_eq!(words.len(), rows * row_words);
        debug_assert_eq!(row_words, w_vars.div_ceil(128));
        Self {
            words,
            row_words,
            rows,
            w_vars,
        }
    }

    /// From K-valued rows (tests / reference paths): the low bit of each
    /// entry is the witness bit (z is bit-valued; see fold_instances_bits).
    pub fn from_k_rows(rows: &[Vec<K>], w_vars: usize) -> Self {
        let mut out = Self::new(rows.len(), w_vars);
        for (u, r) in rows.iter().enumerate() {
            let base = u * out.row_words;
            for j in 0..w_vars {
                if r[j].0 & 1 == 1 {
                    out.words[base + j / 128] |= 1u128 << (j % 128);
                }
            }
        }
        out
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn w_vars(&self) -> usize {
        self.w_vars
    }

    #[inline]
    pub fn bit(&self, u: usize, j: usize) -> u8 {
        debug_assert!(u < self.rows && j < self.w_vars);
        ((self.words[u * self.row_words + j / 128] >> (j % 128)) & 1) as u8
    }

    /// Padded read (out-of-range rows/columns read 0) — the semantics of
    /// the old `Vec<Vec<u8>>` rows' `.get(col).unwrap_or(0)` consumers
    /// ([scale-memory] the byte-per-bit copy no longer exists; readers
    /// stream off the packed words).
    #[inline]
    pub fn bit_padded(&self, u: usize, j: usize) -> u8 {
        if u < self.rows && j < self.w_vars {
            self.bit(u, j)
        } else {
            0
        }
    }

    pub fn iter(&self) -> WitnessIter<'_> {
        WitnessIter { bits: self, u: 0 }
    }

    #[inline]
    pub(crate) fn row_words(&self) -> usize {
        self.row_words
    }
}

// ===========================================================================
// ZLazy — the streaming z view
// ===========================================================================

/// Lazy z view: bit-packed W + the uniform (1, x) suffix (length m/2,
/// `z[2j+1] = suffix[j]`). Instance binds only append challenges; the
/// folded table is materialized on demand, per chunk, from the bits.
pub(crate) struct ZLazy<'a> {
    w: &'a WitnessBits,
    /// (1, x) bits as K (uniform across instances; fold fixed point).
    suffix: Vec<K>,
    log_q: usize,
    /// Bound instance challenges r_1..r_k (VS_RINST draws, in order).
    challenges: Vec<F256>,
}

impl<'a> ZLazy<'a> {
    pub(crate) fn new(w: &'a WitnessBits, suffix: Vec<K>, log_q: usize) -> Self {
        assert_eq!(w.rows(), 1usize << log_q);
        Self {
            w,
            suffix,
            log_q,
            challenges: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn suffix(&self) -> &[K] {
        &self.suffix
    }

    #[inline]
    pub(crate) fn log_q(&self) -> usize {
        self.log_q
    }

    /// Fold level so far = number of bound instance coordinates.
    #[inline]
    pub(crate) fn level(&self) -> usize {
        self.challenges.len()
    }

    /// Remaining instance blocks at the current level.
    #[inline]
    pub(crate) fn blocks(&self) -> usize {
        (1usize << self.log_q) >> self.level()
    }

    /// Instance size in the current block (2^level instances folded).
    #[inline]
    pub(crate) fn block_insts(&self) -> usize {
        1usize << self.level()
    }

    pub(crate) fn bind(&mut self, r: F256) {
        self.challenges.push(r);
    }

    /// eq weights over the current block coordinates: eq(r_1..k, j) for
    /// j = the block's 2^k original-instance offsets (j's bit i is bound by
    /// r_{i+1}; bit 0 first — matches the materialized bind chain and
    /// eq_table256's low-coordinate-first construction).
    pub(crate) fn eq_weights(&self) -> Vec<F256> {
        eq_table256(&self.challenges)
    }

    /// Original witness bit of instance `u`, column `j` (0/1).
    #[inline]
    pub(crate) fn bit(&self, u: usize, j: usize) -> u8 {
        self.w.bit(u, j)
    }

    /// Original binary window in the native K bit basis, width1..128.
    /// Reads at most two stored u128 words; no field-valued cube is built.
    pub(crate) fn word_bits(&self, u: usize, column: usize, width: usize) -> u128 {
        debug_assert!((1..=128).contains(&width) && column + width <= self.w.w_vars);
        let word = u * self.w.row_words + column / 128;
        let shift = column % 128;
        let mut value = self.w.words[word] >> shift;
        if shift != 0 && width > 128 - shift {
            value |= self.w.words[word + 1] << (128 - shift);
        }
        if width < 128 {
            value &= (1u128 << width) - 1;
        }
        value
    }
    pub(crate) fn same_source_and_point(&self, other: &Self) -> bool {
        std::ptr::eq(self.w, other.w)
            && self.log_q == other.log_q
            && self.suffix == other.suffix
            && self.challenges == other.challenges
    }

    /// Transpose at most128 original binary instances into one u128 per
    /// witness column. This bounded binary matrix is never lifted to an
    /// instances*columns F256 cube. Lane0 is the first instance. Public
    /// suffix columns are supplied separately by the outer engine.
    pub(crate) fn packed_columns128(&self, first: usize) -> (Vec<u128>, usize) {
        let count = (self.w.rows - first).min(128);
        let mut columns = vec![0u128; self.w.w_vars];
        for lane in 0..count {
            let row = (first + lane) * self.w.row_words;
            for wi in 0..self.w.row_words {
                let mut bits = self.w.words[row + wi];
                let start = wi * 128;
                if self.w.w_vars - start < 128 {
                    bits &= (1u128 << (self.w.w_vars - start)) - 1;
                }
                while bits != 0 {
                    let column = start + bits.trailing_zeros() as usize;
                    columns[column] |= 1u128 << lane;
                    bits &= bits - 1;
                }
            }
        }
        (columns, count)
    }

    /// XOR the eq-weighted bits of instance `u` into `row`
    /// (row[j] ^= weight where bit(u, j) == 1): one instance's
    /// contribution to a block fold. Zero words skip whole stretches.
    pub(crate) fn xor_row_into(&self, u: usize, wgt: &F256, row: &mut [F256]) {
        let (wl, wh) = (wgt.lo.0, wgt.hi.0);
        let rw = self.w.row_words();
        let base = u * rw;
        for wi in 0..rw {
            let mut word = self.w.words[base + wi];
            if word == 0 {
                continue;
            }
            while word != 0 {
                let b = word.trailing_zeros() as usize;
                let j = wi * 128 + b;
                let f = row[j];
                row[j] = F256 {
                    lo: K(f.lo.0 ^ wl),
                    hi: K(f.hi.0 ^ wh),
                };
                word &= word - 1;
            }
        }
    }

    /// Materialize block `u'`'s W region (z[2j], j < w_vars) as F256:
    /// the eq-weighted fold of the block's 2^level original bit rows —
    /// masked XOR accumulation (fold_instances_bits semantics: products
    /// with 0/1 bits are exact masks).
    ///
    /// `out` must have exactly w_vars slots. Deterministic (pure XOR).
    pub(crate) fn materialize_w(&self, block: usize, eqw: &[F256]) -> Vec<F256> {
        let wv = self.w.w_vars();
        debug_assert_eq!(eqw.len(), self.block_insts());
        let mut lo = vec![0u128; wv];
        let mut hi = vec![0u128; wv];
        let bs = self.block_insts();
        let u0 = block * bs;
        let rw = self.w.row_words();
        for i in 0..bs {
            let wgt = &eqw[i];
            if wgt.is_zero() {
                continue;
            }
            let (wl, wh) = (wgt.lo.0, wgt.hi.0);
            let wbase = (u0 + i) * rw;
            for wi in 0..rw {
                let mut word = self.w.words[wbase + wi];
                if word == 0 {
                    continue;
                }
                while word != 0 {
                    let b = word.trailing_zeros() as usize;
                    let y = wi * 128 + b;
                    lo[y] ^= wl;
                    hi[y] ^= wh;
                    word &= word - 1;
                }
            }
        }
        lo.iter()
            .zip(hi.iter())
            .map(|(&l, &h)| F256 { lo: K(l), hi: K(h) })
            .collect()
    }

    /// Fold the W region over ALL instances at the current challenges
    /// (level = s after the instance phase): the w part of the inner
    /// sum-check's z_fold and of the vW claim. Parallel over word blocks
    /// with FIXED boundaries; every output is a pure XOR of inputs
    /// (bit-identical for any thread count).
    pub(crate) fn fold_all_w(&self) -> Vec<F256> {
        let q = 1usize << self.log_q;
        let wv = self.w.w_vars();
        let eqw = self.eq_weights();
        debug_assert_eq!(eqw.len(), q);
        let mut out = vec![F256::ZERO; wv];
        let rw = self.w.row_words();
        let nw = rw;
        let threads = crate::engine_threads().min(nw.max(1));
        let cw = nw.div_ceil(threads).max(1);
        // word-aligned column chunks: thread t owns words [t*cw, (t+1)*cw)
        // and the matching column slice (words are zero-padded past wv).
        let chunk_cols = cw * 128;
        let blocks: Vec<&mut [F256]> = out.chunks_mut(chunk_cols).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (t, blk) in blocks.into_iter().enumerate() {
                let eqw = &eqw;
                handles.push(s.spawn(move || {
                    let wa = t * cw;
                    let wb = ((t + 1) * cw).min(nw);
                    if wa >= wb {
                        return;
                    }
                    let mut lo = vec![0u128; blk.len()];
                    let mut hi = vec![0u128; blk.len()];
                    for u in 0..q {
                        let wgt = &eqw[u];
                        if wgt.is_zero() {
                            continue;
                        }
                        let (wl, wh) = (wgt.lo.0, wgt.hi.0);
                        let wbase = u * rw;
                        for wi in wa..wb {
                            let mut word = self.w.words[wbase + wi];
                            if word == 0 {
                                continue;
                            }
                            let c0 = (wi - wa) * 128;
                            while word != 0 {
                                let b = word.trailing_zeros() as usize;
                                let k2 = c0 + b;
                                lo[k2] ^= wl;
                                hi[k2] ^= wh;
                                word &= word - 1;
                            }
                        }
                    }
                    for (k2, (&l, &h)) in lo.iter().zip(hi.iter()).enumerate() {
                        blk[k2] = F256 { lo: K(l), hi: K(h) };
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        out
    }

    /// The fully folded z row (length m) at the current challenges:
    /// [w region: fold_all_w] interleaved with the suffix (fixed point).
    /// This is bit-identical to fold_instances_bits over materialized
    /// per-instance z rows (suffix columns fold to themselves; the full
    /// eq table sums to 1).
    pub(crate) fn folded_z(&self) -> Vec<F256> {
        let m = 2 * self.w.w_vars();
        let w_fold = self.fold_all_w();
        let mut z = vec![F256::ZERO; m];
        for j in 0..self.w.w_vars() {
            z[2 * j] = w_fold[j];
            z[2 * j + 1] = F256::from_k(self.suffix[j]);
        }
        z
    }
}

/// Segment fold: seg_fold[l] = sum_u eq(rinst, u) * W[u, col(l)] — the
/// per-segment MLE input for the v_seg claims. Column access reads the
/// segment's contiguous bit window per instance (masked XOR accumulation,
/// chunk-free: the accumulator is one segment row). Parallel over
/// segments (disjoint outputs; pure XOR — deterministic).
#[cfg(test)]
pub(crate) fn fold_segment_w(
    w: &WitnessBits,
    eqw: &[F256],
    log_len: usize,
    col0: usize,
) -> Vec<F256> {
    let len = 1usize << log_len;
    let q = w.rows();
    debug_assert_eq!(eqw.len(), q);
    let mut lo = vec![0u128; len];
    let mut hi = vec![0u128; len];
    let rw = w.row_words();
    for u in 0..q {
        let wgt = &eqw[u];
        if wgt.is_zero() {
            continue;
        }
        let (wl, wh) = (wgt.lo.0, wgt.hi.0);
        let wbase = u * rw;
        // The segment's columns [col0, col0+len) are one contiguous bit
        // window in the row.
        let wi0 = col0 / 128;
        let wi1 = (col0 + len).div_ceil(128);
        let mut l = 0usize;
        for wi in wi0..wi1 {
            let mut word = w.words[wbase + wi];
            // mask bits outside the window at the edges
            let bit0 = if wi == wi0 { col0 % 128 } else { 0 };
            let bit1 = if wi == wi1 - 1 {
                (col0 + len) - wi * 128
            } else {
                128
            };
            if bit1 < 128 {
                word &= (1u128 << bit1).wrapping_sub(1);
            }
            word >>= bit0;
            let nbits = bit1 - bit0;
            while word != 0 {
                let b = word.trailing_zeros() as usize;
                if b >= nbits {
                    break;
                }
                lo[l + b] ^= wl;
                hi[l + b] ^= wh;
                word &= word - 1;
            }
            l += nbits;
        }
    }
    lo.iter()
        .zip(hi.iter())
        .map(|(&a, &b)| F256 { lo: K(a), hi: K(b) })
        .collect()
}

/// Materialize per-instance z rows from the view (DENSE fallback path
/// only: q*m K entries — the pre-fix allocation; kept so
/// MAGNETAR_SPARSE_OUTER=0 and the dense bit-identity reference keep
/// working at small shapes).
pub fn materialize_z_rows(w: &WitnessBits, suffix: &[K], base: &R1cs) -> Vec<Vec<K>> {
    let m = base.m();
    let mut out = Vec::with_capacity(w.rows());
    for u in 0..w.rows() {
        let mut z = vec![K::ZERO; m];
        for j in 0..base.w_vars {
            z[2 * j] = K(w.bit(u, j) as u128);
            z[2 * j + 1] = suffix[j];
        }
        out.push(z);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::XorShift;

    fn rand_bits(rng: &mut XorShift, n: usize) -> Vec<u8> {
        (0..n).map(|_| (rng.next_u64() & 1) as u8).collect()
    }

    /// [scale-memory DIET#6 pin] the packed-at-emission handoff
    /// (`from_packed` over marith `PackedBits` words) is BIT-IDENTICAL to
    /// `from_bits` over the byte-per-bit rows for any shape (incl. widths
    /// that are / aren't multiples of 128).
    #[test]
    fn from_packed_matches_from_bits() {
        let mut rng = XorShift::new(0xD1E7);
        for (rows, w_vars) in [
            (5usize, 128usize),
            (7, 130),
            (4, 96),
            (9, 257),
            (1, 1),
            (16, 8192),
        ] {
            let byte_rows: Vec<Vec<u8>> = (0..rows).map(|_| rand_bits(&mut rng, w_vars)).collect();
            let expect = WitnessBits::from_bits(&byte_rows, w_vars);
            // marith's pack_row loop, verbatim (crate boundary: cannot
            // construct marith::trace::PackedBits here; the layout contract
            // is the words themselves).
            let row_words = w_vars.div_ceil(128);
            let mut words = vec![0u128; rows * row_words];
            for (u, r) in byte_rows.iter().enumerate() {
                for (j, &b) in r.iter().enumerate().take(w_vars) {
                    if b & 1 == 1 {
                        words[u * row_words + j / 128] |= 1u128 << (j % 128);
                    }
                }
            }
            let got = WitnessBits::from_packed(words, row_words, rows, w_vars);
            assert_eq!(got.rows(), expect.rows(), "rows {rows}x{w_vars}");
            assert_eq!(got.w_vars(), expect.w_vars(), "w_vars {rows}x{w_vars}");
            for u in 0..rows {
                for j in 0..w_vars {
                    assert_eq!(
                        got.bit(u, j),
                        expect.bit(u, j),
                        "bit {u},{j} of {rows}x{w_vars}"
                    );
                }
            }
        }
    }

    /// The lazy fold equals a materialized bind chain: after every bind,
    /// view.materialize_w matches the in-place pair fold
    /// pair(x0, x1) = x0 + c*(x0 + x1) of the previous level's rows
    /// (values in F256; char-2 addition makes any order exact).
    #[test]
    fn zlazy_fold_matches_materialized_chain() {
        let mut rng = XorShift::new(0xC0FFEE);
        let f256 = |rng: &mut XorShift| F256 {
            lo: K((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            hi: K((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
        };
        for (log_q, w_vars) in [(3usize, 130usize), (5, 64), (1, 1)] {
            let q = 1usize << log_q;
            let rows: Vec<Vec<u8>> = (0..q).map(|_| rand_bits(&mut rng, w_vars)).collect();
            let suffix: Vec<K> = (0..w_vars)
                .map(|j| K(((j * 7 + 3) % 5 == 0) as u128))
                .collect();
            let w = WitnessBits::from_bits(&rows, w_vars);
            let mut view = ZLazy::new(&w, suffix.clone(), log_q);
            // Reference chain: full per-instance z rows in F256 (w region
            // only — the suffix is a fold fixed point, checked at the end).
            let mut cur: Vec<Vec<F256>> = (0..q)
                .map(|u| {
                    (0..w_vars)
                        .map(|j| F256::from_k(K(rows[u][j] as u128)))
                        .collect()
                })
                .collect();
            for _ in 0..log_q {
                let r = f256(&mut rng);
                view.bind(r);
                let mut next = Vec::with_capacity(cur.len() / 2);
                for pair in cur.chunks(2) {
                    next.push(
                        pair[0]
                            .iter()
                            .zip(pair[1].iter())
                            .map(|(&x0, &x1)| x0.add(r.mul(x0.add(x1))))
                            .collect::<Vec<F256>>(),
                    );
                }
                cur = next;
                let eqw = view.eq_weights();
                for block in 0..view.blocks() {
                    let got = view.materialize_w(block, &eqw);
                    assert_eq!(got, cur[block], "after bind, block {block}");
                }
            }
            // Full fold (level = s): w fold + suffix fixed point.
            let zf = view.folded_z();
            assert_eq!(cur.len(), 1);
            for j in 0..w_vars {
                assert_eq!(zf[2 * j], cur[0][j]);
                assert_eq!(zf[2 * j + 1], F256::from_k(suffix[j]));
            }
        }
    }

    /// WitnessBits packing: bit() round-trips, iter() yields the old
    /// Vec<Vec<K>> surface (K 0/1 per entry).
    #[test]
    fn witness_bits_packing_and_surface() {
        let mut rng = XorShift::new(7);
        let rows: Vec<Vec<u8>> = (0..9).map(|_| rand_bits(&mut rng, 300)).collect();
        let w = WitnessBits::from_bits(&rows, 300);
        assert_eq!(w.rows(), 9);
        assert_eq!(w.w_vars(), 300);
        for (u, r) in rows.iter().enumerate() {
            for j in 0..300 {
                assert_eq!(w.bit(u, j), r[j] & 1);
            }
        }
        // iter surface: rows -> K 0/1 entries
        let collected: Vec<Vec<u8>> = w
            .iter()
            .map(|r| r.iter().map(|k| (k.0 & 1) as u8).collect())
            .collect();
        assert_eq!(collected.len(), 9);
        for u in 0..9 {
            assert_eq!(collected[u].len(), 300);
            assert_eq!(
                collected[u],
                rows[u].iter().map(|&b| b & 1).collect::<Vec<u8>>()
            );
        }
        // from_k_rows keeps only low bits
        let krows: Vec<Vec<K>> = rows
            .iter()
            .map(|r| r.iter().map(|&b| K((b as u128) | (1u128 << 100))).collect())
            .collect();
        let w2 = WitnessBits::from_k_rows(&krows, 300);
        for u in 0..9 {
            for j in 0..300 {
                assert_eq!(w2.bit(u, j), rows[u][j] & 1);
            }
        }
    }

    /// Segment fold equals the naive per-column fold.
    #[test]
    fn fold_segment_matches_naive() {
        let mut rng = XorShift::new(99);
        let (q, w_vars) = (16usize, 200usize);
        let rows: Vec<Vec<u8>> = (0..q).map(|_| rand_bits(&mut rng, w_vars)).collect();
        let w = WitnessBits::from_bits(&rows, w_vars);
        let eqw: Vec<F256> = (0..q)
            .map(|_| {
                F256::from_k(K(
                    (rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)
                ))
            })
            .collect();
        for (log_len, col0) in [(3usize, 40usize), (4, 64), (5, 0), (2, 132)] {
            let got = fold_segment_w(&w, &eqw, log_len, col0);
            let len = 1usize << log_len;
            for l in 0..len {
                let mut acc = F256::ZERO;
                for u in 0..q {
                    if rows[u][col0 + l] & 1 == 1 {
                        acc = acc + eqw[u];
                    }
                }
                assert_eq!(got[l], acc, "log_len={log_len} col0={col0} l={l}");
            }
        }
    }
    #[test]
    fn packed128_columns_match_logical_bits_with_poisoned_tail() {
        let mut rng = XorShift::new(0x128c01);
        for (log_q, width) in [(3usize, 17usize), (8, 129), (9, 256)] {
            let q = 1usize << log_q;
            let rows: Vec<_> = (0..q).map(|_| rand_bits(&mut rng, width)).collect();
            let original = WitnessBits::from_bits(&rows, width);
            let mut words = original.words.clone();
            if width % 128 != 0 {
                for row in 0..q {
                    words[row * original.row_words + original.row_words - 1] |=
                        u128::MAX << (width % 128);
                }
            }
            let bits = WitnessBits::from_packed(words, original.row_words, q, width);
            let view = ZLazy::new(&bits, vec![K::ZERO; width], log_q);
            for first in [0, q.saturating_sub(4), if q > 128 { 128 } else { 0 }] {
                let (columns, count) = view.packed_columns128(first);
                assert_eq!(count, (q - first).min(128));
                assert_eq!(columns.len(), width);
                for col in 0..width {
                    for lane in 0..128 {
                        let expected = if lane < count {
                            rows[first + lane][col]
                        } else {
                            0
                        };
                        assert_eq!(((columns[col] >> lane) & 1) as u8, expected);
                    }
                }
            }
        }
    }

    #[test]
    fn full_field_instance_fold_restriction_equals_every_segment_refold() {
        let mut rng = XorShift::new(0x5e6f01d);
        let rows: Vec<_> = (0..256).map(|_| rand_bits(&mut rng, 256)).collect();
        let w = WitnessBits::from_bits(&rows, 256);
        let mut view = ZLazy::new(&w, vec![K::ZERO; 256], 8);
        for _ in 0..8 {
            view.bind(F256 {
                lo: K(rng.next_u64() as u128),
                hi: K(rng.next_u64() as u128 | 1),
            });
        }
        let eqw = view.eq_weights();
        let folded = view.fold_all_w();
        for log_len in 0..=8 {
            for start in (0..256).step_by(1 << log_len) {
                assert_eq!(
                    &folded[start..start + (1 << log_len)],
                    fold_segment_w(&w, &eqw, log_len, start)
                );
            }
        }
    }
    #[test]
    fn binary_word_windows_match_bits_for_cross_word_and_128_bit_slices() {
        let mut rng = XorShift::new(0x7712);
        let rows: Vec<_> = (0..8).map(|_| rand_bits(&mut rng, 300)).collect();
        let witness = WitnessBits::from_bits(&rows, 300);
        let view = ZLazy::new(&witness, vec![K::ZERO; 300], 3);
        for row in 0..8 {
            for first in [0, 1, 63, 64, 127, 128, 171] {
                for width in [1, 2, 63, 64, 65, 127, 128] {
                    if first + width > 300 {
                        continue;
                    }
                    let mut expected = 0u128;
                    for bit in 0..width {
                        expected |= (rows[row][first + bit] as u128) << bit;
                    }
                    assert_eq!(view.word_bits(row, first, width), expected);
                }
            }
        }
    }
}
```
