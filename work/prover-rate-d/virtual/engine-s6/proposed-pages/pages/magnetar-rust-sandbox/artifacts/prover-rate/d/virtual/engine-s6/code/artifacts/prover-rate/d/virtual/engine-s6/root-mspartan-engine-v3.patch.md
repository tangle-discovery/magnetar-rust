```diff
diff --git a/crates/mspartan/src/lib.rs b/crates/mspartan/src/lib.rs
index def782ab..618a88e5 100644
--- a/crates/mspartan/src/lib.rs
+++ b/crates/mspartan/src/lib.rs
@@ -22,12 +22,13 @@
 use mfield::tower256::F256;
 use mfield::K;
 
+pub mod consumer;
+mod packed_linear;
+pub mod projection_consumer;
 pub mod r1cs;
 pub mod simd;
 pub mod sparse_outer;
-pub mod consumer;
 pub mod store_consumer;
-pub mod projection_consumer;
 // Bit-packed witness storage + the lazy z view streamed by the sparse-outer
 // engine (the z_tables materialization collapse).
 mod zbits;
diff --git a/crates/mspartan/src/packed_linear.rs b/crates/mspartan/src/packed_linear.rs
new file mode 100644
index 00000000..13f2d4ab
--- /dev/null
+++ b/crates/mspartan/src/packed_linear.rs
@@ -0,0 +1,217 @@
+//! Source-derived K linear forms over a binary row, evaluated BEFORE the
+//! F256 instance fold. Linearity makes this exactly the old matrix-on-folded
+//! witness computation. Consecutive basis-bit coefficients consume one packed
+//! word slice instead of multiplying one F256 value for every source bit.
+use crate::r1cs::R1cs;
+use crate::zbits::ZLazy;
+use mfield::{tower256::F256, K};
+
+struct WordRun {
+    column: usize,
+    width: usize,
+    shift: usize,
+}
+#[derive(Default)]
+pub(crate) struct KForm {
+    constant: K,
+    runs: Vec<WordRun>,
+    terms: Vec<(usize, K)>,
+}
+impl KForm {
+    fn compile(entries: &[(u32, u32, K)], suffix: &[K]) -> Self {
+        let mut out = Self::default();
+        let mut witness = Vec::new();
+        for &(_, column, value) in entries {
+            if column & 1 == 1 {
+                if suffix[(column >> 1) as usize] == K::ONE {
+                    out.constant = out.constant.add(value);
+                }
+            } else if value != K::ZERO {
+                witness.push((column as usize / 2, value));
+            }
+        }
+        let mut i = 0;
+        while i < witness.len() {
+            let (column, value) = witness[i];
+            let mut width = 1;
+            let shift = value.0.trailing_zeros() as usize;
+            if value.0.is_power_of_two() {
+                while i + width < witness.len()
+                    && shift + width < 128
+                    && witness[i + width] == (column + width, K(1u128 << (shift + width)))
+                {
+                    width += 1;
+                }
+            }
+            if width >= 2 {
+                out.runs.push(WordRun {
+                    column,
+                    width,
+                    shift,
+                });
+            } else {
+                out.terms.push((column, value));
+            }
+            i += width;
+        }
+        out
+    }
+    fn witness_value(&self, view: &ZLazy<'_>, instance: usize) -> K {
+        let mut value = K::ZERO;
+        for run in &self.runs {
+            value = value.add(K(
+                view.word_bits(instance, run.column, run.width) << run.shift
+            ));
+        }
+        for &(column, coefficient) in &self.terms {
+            if view.bit(instance, column) == 1 {
+                value = value.add(coefficient);
+            }
+        }
+        value
+    }
+    pub(crate) fn fold(&self, view: &ZLazy<'_>, first: usize, weights: &[F256]) -> F256 {
+        let mut value = F256::from_k(self.constant);
+        if self.runs.is_empty() && self.terms.is_empty() {
+            return value;
+        }
+        for (offset, &weight) in weights.iter().enumerate() {
+            let image = self.witness_value(view, first + offset);
+            if image == K::ONE {
+                value = value.add(weight);
+            } else if image != K::ZERO {
+                value = value.add(F256 {
+                    lo: weight.lo.mul(image),
+                    hi: weight.hi.mul(image),
+                });
+            }
+        }
+        value
+    }
+}
+
+pub(crate) struct PackedLinearRows {
+    pub(crate) rows: Vec<(usize, [KForm; 3])>,
+    scalar_coefficients: usize,
+    dynamic_field_forms: usize,
+}
+impl PackedLinearRows {
+    pub(crate) fn compile(
+        base: &R1cs,
+        row_start: &[Vec<u32>; 3],
+        union: &[u32],
+        bool_mats: &[bool; 3],
+        suffix: &[K],
+    ) -> Option<Self> {
+        if bool_mats.iter().all(|&b| b) || suffix.iter().any(|v| v.0 > 1) {
+            return None;
+        }
+        let mats = [&base.a.entries, &base.b.entries, &base.c.entries];
+        let mut scalar_coefficients = 0;
+        let mut dynamic_field_forms = 0;
+        let mut packed_runs = 0;
+        let rows = union
+            .iter()
+            .map(|&r| {
+                let row = r as usize;
+                let forms = std::array::from_fn(|mi| {
+                    let entries =
+                        &mats[mi][row_start[mi][row] as usize..row_start[mi][row + 1] as usize];
+                    let form = KForm::compile(entries, suffix);
+                    packed_runs += form.runs.len();
+                    if !bool_mats[mi] {
+                        scalar_coefficients += entries.len();
+                        dynamic_field_forms +=
+                            usize::from(!form.runs.is_empty() || !form.terms.is_empty());
+                    }
+                    form
+                });
+                (row, forms)
+            })
+            .collect();
+        if packed_runs == 0 {
+            return None;
+        }
+        Some(Self {
+            rows,
+            scalar_coefficients,
+            dynamic_field_forms,
+        })
+    }
+    pub(crate) fn public_work_shape(&self) -> (usize, usize, usize) {
+        (
+            self.rows.len(),
+            self.scalar_coefficients,
+            self.dynamic_field_forms,
+        )
+    }
+
+    /// Choose by the public source's field-operation bound, not a security
+    /// parameter or a machine-tuned cutoff. Embedding one K image costs two
+    /// K multiplications; the old path pays that per matrix coefficient.
+    pub(crate) fn use_at_level(&self, level: usize) -> bool {
+        level > 0
+            && (1usize << level)
+                .checked_mul(self.dynamic_field_forms)
+                .is_some_and(|cost| cost < self.scalar_coefficients)
+    }
+}
+
+#[cfg(test)]
+mod tests {
+    use super::*;
+    use crate::WitnessBits;
+    use mpoly::eq_table256;
+    #[test]
+    fn compiled_words_and_constants_equal_original_linear_form_at_full_field_points() {
+        let rows: Vec<Vec<u8>> = (0..32)
+            .map(|u| {
+                (0..256)
+                    .map(|b| (((u * 113 + b * 19 + (u ^ b) * 7) >> (b % 6)) & 1) as u8)
+                    .collect()
+            })
+            .collect();
+        let witness = WitnessBits::from_bits(&rows, 256);
+        let suffix: Vec<_> = (0..256).map(|i| K((i % 3 == 0) as u128)).collect();
+        let view = ZLazy::new(&witness, suffix.clone(), 5);
+        for (first_column, width, shift) in [(0usize, 64usize, 0usize), (65, 64, 64), (96, 128, 0)]
+        {
+            let mut entries: Vec<_> = (0..width)
+                .map(|b| (0, (2 * (first_column + b)) as u32, K(1u128 << (shift + b))))
+                .collect();
+            entries.extend([
+                (0, 3, K(0xf00123456789abcdef)),
+                (0, 481, K(1u128 << 127)),
+                (0, 480, K(0x9876543210abcdef)),
+            ]);
+            entries.sort_by_key(|&(_, col, _)| col);
+            let form = KForm::compile(&entries, &suffix);
+            assert!(!form.runs.is_empty());
+            for k in 0..=4 {
+                let point: Vec<_> = (0..k)
+                    .map(|i| F256 {
+                        lo: K(17 + i as u128 * 7),
+                        hi: K(109 + i as u128 * 31),
+                    })
+                    .collect();
+                let weights = eq_table256(&point);
+                let mut expected = F256::ZERO;
+                for (u, &weight) in weights.iter().enumerate() {
+                    let mut image = K::ZERO;
+                    for &(_, col, coef) in &entries {
+                        let bit = if col & 1 == 0 {
+                            rows[u][col as usize / 2]
+                        } else {
+                            suffix[col as usize / 2].0 as u8
+                        };
+                        if bit == 1 {
+                            image = image.add(coef);
+                        }
+                    }
+                    expected = expected + weight * F256::from_k(image);
+                }
+                assert_eq!(form.fold(&view, 0, &weights), expected);
+            }
+        }
+    }
+}
diff --git a/crates/mspartan/src/sparse_outer.rs b/crates/mspartan/src/sparse_outer.rs
index 0b125df4..f7035731 100644
--- a/crates/mspartan/src/sparse_outer.rs
+++ b/crates/mspartan/src/sparse_outer.rs
@@ -28,6 +28,7 @@
 //! the Flat engine on the same witnesses; pinned by
 //! `sparse_outer_lazy_matches_flat`).
 
+use crate::packed_linear::PackedLinearRows;
 use crate::r1cs::R1cs;
 use crate::zbits::{WitnessBits, ZLazy};
 use mfield::tower256::F256;
@@ -322,6 +323,31 @@ fn fused_pair_level0(
     );
 }
 
+fn compiled_pair(
+    out: &mut [F256],
+    forms: &PackedLinearRows,
+    view: &ZLazy<'_>,
+    eqw: &[F256],
+    pair: usize,
+    erho: &[F256],
+    eu: &[F256],
+) {
+    let first = 2 * pair * eqw.len();
+    let second = first + eqw.len();
+    let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
+    for (row, form) in &forms.rows {
+        let [a0, b0, c0] = std::array::from_fn(|i| form[i].fold(view, first, eqw));
+        let [a1, b1, c1] = std::array::from_fn(|i| form[i].fold(view, second, eqw));
+        let p0 = a0.mul(b0);
+        let p1 = a1.mul(b1);
+        let cross = a0.add(a1).mul(b0.add(b1));
+        g0 = g0.add(erho[*row].mul(p0.add(c0)));
+        g1 = g1.add(erho[*row].mul(cross.add(p0).add(p1).add(c0).add(c1)));
+        g2 = g2.add(erho[*row].mul(cross));
+    }
+    pair_scaled_from_g(out, eu[2 * pair], eu[2 * pair + 1], g0, g1, g2);
+}
+
 /// [attack-sumcheck W2] FUSED level>=1 pair contribution for ONE engine
 /// over the SHARED materialized rows ra/rb: 6 `lin_row_f` walks +
 /// Karatsuba + erho scaling per union row — the same values as the
@@ -493,6 +519,11 @@ pub struct SparseOuter<'a> {
     /// the lazy instance rounds iterate exactly these rows (all others
     /// contribute exact zeros to every round message).
     union_rows: Vec<u32>,
+    // Only instance-phase summands proven identically zero on the whole
+    // binary instance cube may be absent here. Matrices and row rounds
+    // retain every original constraint.
+    instance_rows: Vec<u32>,
+    early_forms: Option<PackedLinearRows>,
 }
 
 impl<'a> SparseOuter<'a> {
@@ -570,7 +601,22 @@ impl<'a> SparseOuter<'a> {
                 union_rows.len(),
             );
         }
+        let early_forms = match &src {
+            Src::Lazy(view) => {
+                PackedLinearRows::compile(base, &row_start, &union_rows, &bool_mats, view.suffix())
+            }
+            _ => None,
+        };
+        if vsr_enabled() {
+            if let Some(forms) = &early_forms {
+                let (rows, coefficients, dynamic) = forms.public_work_shape();
+                eprintln!("[vsr] packed-K plan rows={rows} scalar_coefficients={coefficients} dynamic_field_forms={dynamic}");
+            }
+        }
+        let instance_rows = union_rows.clone();
         SparseOuter {
+            instance_rows,
+            early_forms,
             base: base.clone(),
             src,
             row: None,
@@ -614,6 +660,183 @@ impl<'a> SparseOuter<'a> {
         self.z_fold_cache.take()
     }
 
+    fn packed128_eligible(&self) -> bool {
+        matches!(&self.src,Src::Lazy(v) if v.level()==0 && v.blocks()>1
+            && v.suffix().iter().all(|x| x.0<=1))
+            && self.bool_mats.iter().all(|&b| b)
+    }
+
+    /// First binary outer round,128 instances at a time. Sparse matrix
+    /// products become XORs of128-bit column vectors; quadratic residuals
+    /// become AND/XOR masks on64 pairs. Public eq weights remain F256.
+    /// Accumulate rho weights into each selected pair BEFORE its instance
+    /// weighting, so no new per-row F256 multiplication is introduced.
+    /// Invalid assignments are handled identically: h0,h1,h2 are computed,
+    /// never assumed zero. Scratch is O(witness_columns+matrix_rows+128), independent T.
+    fn instance_round_packed128(&mut self) -> [F256; 4] {
+        let engine: &Self = &*self;
+        let view = match &engine.src {
+            Src::Lazy(v) => v,
+            _ => unreachable!(),
+        };
+        let q = view.blocks();
+        let uk = q.trailing_zeros() as usize;
+        let erho = engine.eq_rho_table(uk, engine.base.m());
+        let eu = mpoly::eq_table256(&engine.tau[..uk]);
+        let blocks = q.div_ceil(128);
+        let threads = engine.threads.min(blocks.max(1));
+        let chunk = blocks.div_ceil(threads);
+        let mats = [
+            &engine.base.a.entries,
+            &engine.base.b.entries,
+            &engine.base.c.entries,
+        ];
+        let mut partials: Vec<_> = (0..threads)
+            .map(|_| ([F256::ZERO; 4], vec![31u8; engine.base.m()]))
+            .collect();
+        std::thread::scope(|scope| {
+            for (worker, (result, flags)) in partials.iter_mut().enumerate() {
+                let erho = &erho;
+                let eu = &eu;
+                let mats = &mats;
+                scope.spawn(move || {
+                    for block in worker * chunk..((worker + 1) * chunk).min(blocks) {
+                        let first = block * 128;
+                        let (columns, count) = view.packed_columns128(first);
+                        let active = if count == 128 {
+                            u128::MAX
+                        } else {
+                            (1u128 << count) - 1
+                        };
+                        let mut sums = [[F256::ZERO; 3]; 64];
+                        for &rho in &engine.union_rows {
+                            let row = rho as usize;
+                            let mut images = [0u128; 3];
+                            for mi in 0..3 {
+                                for &(_, col, value) in &mats[mi][engine.row_start[mi][row] as usize
+                                    ..engine.row_start[mi][row + 1] as usize]
+                                {
+                                    if value == K::ONE {
+                                        images[mi] ^= if col & 1 == 0 {
+                                            columns[(col >> 1) as usize]
+                                        } else if view.suffix()[(col >> 1) as usize] == K::ONE {
+                                            active
+                                        } else {
+                                            0
+                                        };
+                                    }
+                                }
+                            }
+                            const EVEN: u128 = 0x55555555555555555555555555555555;
+                            let [a, b, c] = images;
+                            // Exact full-subcube audit, including every lane of
+                            // every block. A constant factor plus zero residual
+                            // makes this summand identically zero for ALL F256
+                            // instance points, not merely the current challenge.
+                            let state = u8::from(a == 0)
+                                | (u8::from(a == active) << 1)
+                                | (u8::from(b == 0) << 2)
+                                | (u8::from(b == active) << 3)
+                                | (u8::from(((a & b) ^ c) == 0) << 4);
+                            flags[row] &= state;
+                            let (a0, a1) = (a & EVEN, (a >> 1) & EVEN);
+                            let (b0, b1) = (b & EVEN, (b >> 1) & EVEN);
+                            let (c0, c1) = (c & EVEN, (c >> 1) & EVEN);
+                            let cross = (a0 ^ a1) & (b0 ^ b1);
+                            let h = [
+                                (a0 & b0) ^ c0,
+                                cross ^ (a0 & b0) ^ (a1 & b1) ^ c0 ^ c1,
+                                cross,
+                            ];
+                            for (i, mut mask) in h.into_iter().enumerate() {
+                                while mask != 0 {
+                                    let pair = mask.trailing_zeros() as usize / 2;
+                                    sums[pair][i] = sums[pair][i].add(erho[row]);
+                                    mask &= mask - 1;
+                                }
+                            }
+                        }
+                        for pair in 0..count / 2 {
+                            let [g0, g1, g2] = sums[pair];
+                            pair_scaled_from_g(
+                                result,
+                                eu[first + 2 * pair],
+                                eu[first + 2 * pair + 1],
+                                g0,
+                                g1,
+                                g2,
+                            );
+                        }
+                    }
+                });
+            }
+        });
+        let mut result = [F256::ZERO; 4];
+        let mut checked = vec![31u8; engine.base.m()];
+        for (partial, flags) in partials {
+            for i in 0..4 {
+                result[i] = result[i].add(partial[i]);
+            }
+            for (state, block_state) in checked.iter_mut().zip(flags) {
+                *state &= block_state;
+            }
+        }
+        let active_rows = engine
+            .union_rows
+            .iter()
+            .copied()
+            .filter(|&row| {
+                let state = checked[row as usize];
+                !(state & 16 != 0 && state & 15 != 0)
+            })
+            .collect();
+        let total = engine.union_rows.len();
+        self.instance_rows = active_rows;
+        if vsr_enabled() {
+            eprintln!("[vsr] exact binary instance summands active={} total={total} all_original_instances={q}",self.instance_rows.len());
+        }
+        result
+    }
+
+    fn early_forms_eligible(&self) -> bool {
+        matches!(&self.src,Src::Lazy(v) if self.early_forms.as_ref().is_some_and(|f|f.use_at_level(v.level())) && v.blocks()>1)
+    }
+    fn instance_round_early_forms(&self) -> [F256; 4] {
+        let view = match &self.src {
+            Src::Lazy(v) => v,
+            _ => unreachable!(),
+        };
+        let q = view.blocks();
+        let uk = q.trailing_zeros() as usize;
+        let erho = self.eq_rho_table(uk, self.base.m());
+        let eu = mpoly::eq_table256(&self.tau[..uk]);
+        let eqw = view.eq_weights();
+        let forms = self.early_forms.as_ref().unwrap();
+        let pairs = q / 2;
+        let threads = self.threads.min(pairs.max(1));
+        let chunk = pairs.div_ceil(threads);
+        let mut partials = vec![[F256::ZERO; 4]; threads];
+        std::thread::scope(|scope| {
+            for (worker, out) in partials.iter_mut().enumerate() {
+                let erho = &erho;
+                let eu = &eu;
+                let eqw = &eqw;
+                scope.spawn(move || {
+                    for pair in worker * chunk..((worker + 1) * chunk).min(pairs) {
+                        compiled_pair(out, forms, view, eqw, pair, erho, eu);
+                    }
+                });
+            }
+        });
+        let mut out = [F256::ZERO; 4];
+        for part in partials {
+            for i in 0..4 {
+                out[i] = out[i].add(part[i]);
+            }
+        }
+        out
+    }
+
     /// Degree-3 round polynomial `[c0..c3]`.
     pub fn round_polynomial(&mut self) -> Vec<F256> {
         let len = self.cur_len();
@@ -635,6 +858,8 @@ impl<'a> SparseOuter<'a> {
             debug_assert!(self.row.is_none(), "row tables exist in instance phase");
             let r = match &self.src {
                 Src::Flat { .. } => self.instance_round(len / m, m),
+                Src::Lazy(_) if self.packed128_eligible() => self.instance_round_packed128(),
+                Src::Lazy(_) if self.early_forms_eligible() => self.instance_round_early_forms(),
                 Src::Lazy(_) => self.instance_round_lazy(len / m, m),
             };
             if vsr_enabled() {
@@ -678,18 +903,38 @@ impl<'a> SparseOuter<'a> {
     pub fn round_polynomial_pair(&mut self, other: &mut SparseOuter<'_>) -> (Vec<F256>, Vec<F256>) {
         let len = self.cur_len();
         let m = self.base.m();
+        let same_view = matches!((&self.src,&other.src),(Src::Lazy(a),Src::Lazy(b)) if a.same_source_and_point(b));
+        if len == m
+            && other.cur_len() == m
+            && other.base.m() == m
+            && self.row.is_none()
+            && other.row.is_none()
+            && same_view
+        {
+            let z = self.boundary_z();
+            let (a, b, c) = matvec_f(&z, &self.base, &self.bool_mats);
+            self.row = Some([a, b, c]);
+            self.z_fold_cache = Some(z.clone());
+            let (a, b, c) = matvec_f(&z, &other.base, &other.bool_mats);
+            other.row = Some([a, b, c]);
+            other.z_fold_cache = Some(z);
+        }
         let fusable = len > m
             && self.row.is_none()
             && other.row.is_none()
             && other.cur_len() == len
             && other.base.m() == m
-            && matches!(&self.src, Src::Lazy(_))
-            && matches!(&other.src, Src::Lazy(_));
+            && same_view;
         if !fusable {
             let a = self.round_polynomial();
             let b = other.round_polynomial();
             return (a, b);
         }
+        // Level0 binary matvecs can use128 lanes instead of pair-at-a-time
+        // bit reads. There are no folded rows to share in this first round.
+        if self.packed128_eligible() || other.packed128_eligible() {
+            return (self.round_polynomial(), other.round_polynomial());
+        }
         let t0 = std::time::Instant::now();
         let view = match &self.src {
             Src::Lazy(v) => v,
@@ -735,7 +980,7 @@ impl<'a> SparseOuter<'a> {
                 &self.base.c.entries,
             ],
             row_start: &self.row_start,
-            union: &self.union_rows,
+            union: &self.instance_rows,
             bool_mats: &self.bool_mats,
             erho: &erho_a,
             eu: &eu_a,
@@ -747,11 +992,13 @@ impl<'a> SparseOuter<'a> {
                 &other.base.c.entries,
             ],
             row_start: &other.row_start,
-            union: &other.union_rows,
+            union: &other.instance_rows,
             bool_mats: &other.bool_mats,
             erho: &erho_b,
             eu: &eu_b,
         };
+        let ca = self.early_forms.as_ref().filter(|f| f.use_at_level(level));
+        let cb = other.early_forms.as_ref().filter(|f| f.use_at_level(level));
         let mut partials = vec![F256::ZERO; 4 * threads * 2];
         let clen = pairs.div_ceil(threads).max(1);
         {
@@ -775,17 +1022,27 @@ impl<'a> SparseOuter<'a> {
                                 fused_pair_level0(ha, &pa, 2 * u2, 2 * u2 + 1, view, suffix_k);
                                 fused_pair_level0(hb, &pb, 2 * u2, 2 * u2 + 1, view, suffix_k);
                             } else {
-                                accum_blocks(
-                                    view,
-                                    &eqw,
-                                    level,
-                                    2 * u2,
-                                    2 * u2 + 1,
-                                    &mut ra,
-                                    &mut rb,
-                                );
-                                fused_pair_rows(ha, &pa, &ra, &rb, suffix_f, u2);
-                                fused_pair_rows(hb, &pb, &ra, &rb, suffix_f, u2);
+                                if ca.is_none() || cb.is_none() {
+                                    accum_blocks(
+                                        view,
+                                        &eqw,
+                                        level,
+                                        2 * u2,
+                                        2 * u2 + 1,
+                                        &mut ra,
+                                        &mut rb,
+                                    );
+                                }
+                                if let Some(forms) = ca {
+                                    compiled_pair(ha, forms, view, &eqw, u2, pa.erho, pa.eu);
+                                } else {
+                                    fused_pair_rows(ha, &pa, &ra, &rb, suffix_f, u2);
+                                }
+                                if let Some(forms) = cb {
+                                    compiled_pair(hb, forms, view, &eqw, u2, pb.erho, pb.eu);
+                                } else {
+                                    fused_pair_rows(hb, &pb, &ra, &rb, suffix_f, u2);
+                                }
                             }
                         }
                     }));
@@ -1138,7 +1395,7 @@ impl<'a> SparseOuter<'a> {
             &self.base.c.entries,
         ];
         let row_start = &self.row_start;
-        let union = &self.union_rows;
+        let union = &self.instance_rows;
         let bm = &self.bool_mats;
         let all_bool = bm[0] && bm[1] && bm[2];
         let clen = pairs.div_ceil(threads).max(1);
@@ -1977,4 +2234,285 @@ mod tests {
             assert_eq!(flat.take_folded_z(), lazy.take_folded_z(), "folded z");
         }
     }
+    #[test]
+    fn packed128_first_round_matches_scalar_and_dense_across_blocks() {
+        let mut seed = 0x128b17u64;
+        for (log_q, log_m) in [(1usize, 4usize), (7, 6), (8, 6), (9, 7)] {
+            let (q, m) = (1usize << log_q, 1usize << log_m);
+            let width = m / 2;
+            let make = |offset: u32| {
+                let mut entries = Vec::new();
+                for row in 0..m as u32 {
+                    for k in 0..4u32 {
+                        if (row + k + offset) % 3 != 0 {
+                            entries.push((row, (row * 7 + k + offset) % m as u32, K::ONE));
+                        }
+                    }
+                }
+                entries.sort_by_key(|&(r, c, _)| (r, c));
+                SparseMat::from_entries(m, m, entries)
+            };
+            let base = R1cs::new(make(0), make(7), make(13), width, width - 1).unwrap();
+            let rows: Vec<Vec<K>> = (0..q)
+                .map(|_| {
+                    (0..width)
+                        .map(|_| K(splitmix(&mut seed) as u128 & 1))
+                        .collect()
+                })
+                .collect();
+            let suffix: Vec<K> = (0..width)
+                .map(|_| K(splitmix(&mut seed) as u128 & 1))
+                .collect();
+            let w = WitnessBits::from_k_rows(&rows, width);
+            let tau: Vec<_> = (0..log_q + log_m).map(|_| rand_f256(&mut seed)).collect();
+            let mut packed = SparseOuter::new_lazy(&w, suffix.clone(), &base, log_q, tau.clone())
+                .with_threads(3);
+            assert!(packed.packed128_eligible());
+            let scalar = packed.instance_round_lazy(q, m);
+            let wide = packed.instance_round_packed128();
+            assert_eq!(wide, scalar, "q={q}");
+            let mut single = SparseOuter::new_lazy(&w, suffix.clone(), &base, log_q, tau.clone())
+                .with_threads(1);
+            assert_eq!(single.instance_round_packed128(), wide);
+            let flat: Vec<_> = (0..q)
+                .flat_map(|u| {
+                    (0..m).map({
+                        let rows = &rows;
+                        let suffix = &suffix;
+                        move |y| {
+                            if y % 2 == 0 {
+                                rows[u][y / 2]
+                            } else {
+                                suffix[y / 2]
+                            }
+                        }
+                    })
+                })
+                .collect();
+            let mut reference = SparseOuter::new(flat, &base, log_q, tau.clone()).with_threads(2);
+            assert_eq!(vandermonde_pub(&wide), reference.round_polynomial());
+            // General coefficients must stay on the exact field path.
+            let mut general = base.clone();
+            general.a.entries[0].2 = K(2);
+            let fallback = SparseOuter::new_lazy(&w, suffix, &general, log_q, tau);
+            assert!(!fallback.packed128_eligible());
+        }
+    }
+    #[test]
+    fn compiled_early_images_match_dense_for_structured_k_rows_every_round() {
+        let mut seed = 0xc0ffee781u64;
+        let (log_q, log_m) = (8usize, 9usize);
+        let (q, m) = (1usize << log_q, 1usize << log_m);
+        let width = m / 2;
+        let matrix = |start: usize, bits: usize, shift: usize| {
+            let mut entries = Vec::new();
+            for row in 0..9u32 {
+                for bit in 0..bits {
+                    entries.push((row, (2 * (start + bit)) as u32, K(1u128 << (shift + bit))));
+                }
+                entries.push((row, 2 * row + 1, K(0xabc0011223344556677)));
+            }
+            entries.sort_by_key(|&(r, c, _)| (r, c));
+            SparseMat::from_entries(m, m, entries)
+        };
+        let base = R1cs::new(
+            matrix(0, 64, 0),
+            matrix(96, 128, 0),
+            matrix(32, 64, 64),
+            width,
+            width - 1,
+        )
+        .unwrap();
+        let rows: Vec<Vec<K>> = (0..q)
+            .map(|_| {
+                (0..width)
+                    .map(|_| K(splitmix(&mut seed) as u128 & 1))
+                    .collect()
+            })
+            .collect();
+        let suffix: Vec<_> = (0..width)
+            .map(|_| K(splitmix(&mut seed) as u128 & 1))
+            .collect();
+        let witness = WitnessBits::from_k_rows(&rows, width);
+        let tau: Vec<_> = (0..log_q + log_m).map(|_| rand_f256(&mut seed)).collect();
+        let flat: Vec<_> = (0..q)
+            .flat_map(|u| {
+                (0..m).map({
+                    let rows = &rows;
+                    let suffix = &suffix;
+                    move |c| {
+                        if c % 2 == 0 {
+                            rows[u][c / 2]
+                        } else {
+                            suffix[c / 2]
+                        }
+                    }
+                })
+            })
+            .collect();
+        let mut reference = SparseOuter::new(flat, &base, log_q, tau.clone()).with_threads(2);
+        let mut packed = SparseOuter::new_lazy(&witness, suffix, &base, log_q, tau).with_threads(3);
+        assert!(packed.early_forms.is_some());
+        let mut used = 0;
+        for round in 0..log_q + log_m {
+            used += usize::from(packed.early_forms_eligible());
+            assert_eq!(
+                reference.round_polynomial(),
+                packed.round_polynomial(),
+                "round{round}"
+            );
+            let challenge = rand_f256(&mut seed);
+            reference.bind(challenge);
+            packed.bind(challenge);
+        }
+        assert!(used >= 4);
+        assert_eq!(reference.finish(), packed.finish());
+    }
+
+    #[test]
+    fn fused_reuse_requires_same_witness_suffix_and_full_field_point() {
+        let m = 32;
+        let width = m / 2;
+        let log_q = 3;
+        let q = 1 << log_q;
+        let mut seed = 0xb01d701u64;
+        let matrix = SparseMat::from_entries(m, m, (0..m as u32).map(|r| (r, r, K::ONE)).collect());
+        let base = R1cs::new(matrix.clone(), matrix.clone(), matrix, width, width - 1).unwrap();
+        let rows: Vec<Vec<K>> = (0..q)
+            .map(|_| {
+                (0..width)
+                    .map(|_| K(splitmix(&mut seed) as u128 & 1))
+                    .collect()
+            })
+            .collect();
+        let w1 = WitnessBits::from_k_rows(&rows, width);
+        let mut other = rows.clone();
+        other[0][0] = other[0][0] + K::ONE;
+        let w2 = WitnessBits::from_k_rows(&other, width);
+        let suffix = vec![K::ONE; width];
+        let tau: Vec<_> = (0..log_q + base.log_m)
+            .map(|_| rand_f256(&mut seed))
+            .collect();
+        for scenario in 0..3 {
+            let second = if scenario == 0 { &w2 } else { &w1 };
+            let mut second_suffix = suffix.clone();
+            if scenario == 2 {
+                second_suffix[0] = second_suffix[0] + K::ONE;
+            }
+            let mut sa = SparseOuter::new_lazy(&w1, suffix.clone(), &base, log_q, tau.clone());
+            let mut sb =
+                SparseOuter::new_lazy(second, second_suffix.clone(), &base, log_q, tau.clone());
+            let mut fa = SparseOuter::new_lazy(&w1, suffix.clone(), &base, log_q, tau.clone());
+            let mut fb =
+                SparseOuter::new_lazy(second, second_suffix.clone(), &base, log_q, tau.clone());
+            for round in 0..log_q + base.log_m {
+                let (a, b) = (sa.round_polynomial(), sb.round_polynomial());
+                let (c, d) = fa.round_polynomial_pair(&mut fb);
+                assert_eq!((a, b), (c, d));
+                let ra = rand_f256(&mut seed);
+                let rb = if scenario == 1 && round == 0 {
+                    ra + F256 {
+                        lo: K::ZERO,
+                        hi: K::ONE,
+                    }
+                } else {
+                    ra
+                };
+                sa.bind(ra);
+                fa.bind(ra);
+                sb.bind(rb);
+                fb.bind(rb);
+            }
+        }
+    }
+    #[test]
+    fn full_cube_zero_audit_retains_booleanity_and_last_block_faults() {
+        let (log_q, log_m) = (8usize, 5usize);
+        let (q, m) = (1usize << log_q, 1usize << log_m);
+        let width = m / 2;
+        let a = vec![
+            (0, 0, K::ONE),
+            (0, 2, K::ONE),
+            (2, 0, K::ONE),
+            (3, 4, K::ONE),
+            (5, 10, K::ONE),
+            (6, 12, K::ONE),
+        ];
+        let b = vec![
+            (0, 1, K::ONE),
+            (1, 0, K::ONE),
+            (2, 0, K::ONE),
+            (3, 4, K::ONE),
+            (4, 0, K::ONE),
+            (5, 0, K::ONE),
+            (6, 0, K::ONE),
+        ];
+        let c = vec![
+            (0, 0, K::ONE),
+            (0, 2, K::ONE),
+            (2, 0, K::ONE),
+            (3, 4, K::ONE),
+            (4, 8, K::ONE),
+            (5, 0, K::ONE),
+        ];
+        let base = R1cs::new(
+            SparseMat::from_entries(m, m, a),
+            SparseMat::from_entries(m, m, b),
+            SparseMat::from_entries(m, m, c),
+            width,
+            width - 1,
+        )
+        .unwrap();
+        let rows: Vec<Vec<K>> = (0..q)
+            .map(|u| {
+                let mut r = vec![K::ZERO; width];
+                r[0] = K((u & 1) as u128);
+                r[1] = K(((u >> 1) & 1) as u128);
+                r[2] = K((u < 128) as u128);
+                r[4] = K((u == q - 1) as u128);
+                r[5] = K::ONE;
+                r
+            })
+            .collect();
+        let witness = WitnessBits::from_k_rows(&rows, width);
+        let mut suffix = vec![K::ZERO; width];
+        suffix[0] = K::ONE;
+        let mut seed = 0x70c0be1u64;
+        let tau: Vec<_> = (0..log_q + log_m).map(|_| rand_f256(&mut seed)).collect();
+        let flat: Vec<_> = (0..q)
+            .flat_map(|u| {
+                (0..m).map({
+                    let rows = &rows;
+                    let suffix = &suffix;
+                    move |col| {
+                        if col % 2 == 0 {
+                            rows[u][col / 2]
+                        } else {
+                            suffix[col / 2]
+                        }
+                    }
+                })
+            })
+            .collect();
+        let mut reference = SparseOuter::new(flat, &base, log_q, tau.clone());
+        let mut packed = SparseOuter::new_lazy(&witness, suffix.clone(), &base, log_q, tau.clone())
+            .with_threads(3);
+        let mut single = SparseOuter::new_lazy(&witness, suffix, &base, log_q, tau).with_threads(1);
+        for round in 0..log_q + log_m {
+            let expected = reference.round_polynomial();
+            assert_eq!(packed.round_polynomial(), expected);
+            assert_eq!(single.round_polynomial(), expected);
+            if round == 0 {
+                assert_eq!(packed.instance_rows, vec![2, 3, 4]);
+                assert_eq!(single.instance_rows, vec![2, 3, 4]);
+                assert_eq!(packed.union_rows.len(), 7);
+            }
+            let challenge = rand_f256(&mut seed);
+            reference.bind(challenge);
+            packed.bind(challenge);
+            single.bind(challenge);
+        }
+        assert_eq!(reference.finish(), packed.finish());
+        assert_eq!(reference.finish(), single.finish());
+    }
 }
diff --git a/crates/mspartan/src/virtual.rs b/crates/mspartan/src/virtual.rs
index 2366287a..cfe26cad 100644
--- a/crates/mspartan/src/virtual.rs
+++ b/crates/mspartan/src/virtual.rs
@@ -4,7 +4,7 @@
 
 use crate::r1cs::MATS;
 use crate::simd::SimdR1cs;
-use crate::zbits::{fold_segment_w, materialize_z_rows, WitnessBits};
+use crate::zbits::{materialize_z_rows, WitnessBits};
 use crate::{dom, ChallengeSource, ScBridge, SegmentLayout, SpartanError, VirtualClaim};
 use mfield::tower256::F256;
 use mfield::K;
@@ -421,43 +421,20 @@ pub fn virtual_spartan_prove<S: ChallengeSource>(
     // vW = W_MLE(rinst, rcol) from the pre-extracted w part of z_fold.
     let v_w = fold_table256(&w_fold, rcol);
     crate::vs_tmark("vs:vw");
-    // Step 6: per-segment values v_i = W_i_MLE(rinst, r_i), streamed from
-    // the bit-packed witness (each segment's columns are one contiguous
-    // bit window per instance; masked-XOR eq folds — deterministic).
-    let q = 1usize << s;
+    // Step 6: restriction commutes with the already-completed instance
+    // fold. Reuse its exact F256 values instead of scanning the original
+    // packed witness a second time (one full T*columns pass per proof).
+    // The fixed suffix and local low-coordinate order are unchanged.
     let mut v_seg = vec![F256::ZERO; layout.segments.len()];
-    {
-        // segments are independent — parallel over segments (disjoint
-        // outputs; each v_seg[i] is a pure function of the witness bits)
-        let segs: Vec<(usize, &crate::Segment)> = layout
-            .segments
-            .iter()
-            .enumerate()
-            .filter(|(_, seg)| !seg.padding)
-            .collect();
-        let eqw = eq_table256(&rinst);
-        debug_assert_eq!(eqw.len(), q);
-        let threads = crate::engine_threads().min(segs.len().max(1));
-        let clen = segs.len().div_ceil(threads).max(1);
-        let v_out = std::sync::Mutex::new(&mut v_seg);
-        std::thread::scope(|sc| {
-            let mut handles = Vec::new();
-            for chunk in segs.chunks(clen) {
-                let v_out = &v_out;
-                let eqw = &eqw;
-                handles.push(sc.spawn(move || {
-                    for (i, seg) in chunk {
-                        let col0 = layout.column(*i, 0);
-                        let seg_fold = fold_segment_w(w, eqw, seg.log_len, col0);
-                        let v = fold_table256(&seg_fold, &rcol[..seg.log_len]);
-                        v_out.lock().unwrap()[*i] = v;
-                    }
-                }));
-            }
-            for h in handles {
-                let _ = h.join();
-            }
-        });
+    for (i, seg) in layout.segments.iter().enumerate() {
+        if !seg.padding {
+            let col0 = layout.column(i, 0);
+            let end = col0
+                .checked_add(1usize << seg.log_len)
+                .ok_or(SpartanError::BadLayout)?;
+            let values = w_fold.get(col0..end).ok_or(SpartanError::BadLayout)?;
+            v_seg[i] = fold_table256(values, &rcol[..seg.log_len]);
+        }
     }
     crate::vs_tmark("vs:segs");
     absorb_inner_terminal(ts, s, log_m, layout, v_w, &v_seg);
diff --git a/crates/mspartan/src/zbits.rs b/crates/mspartan/src/zbits.rs
index e0878dad..cb5ebd27 100644
--- a/crates/mspartan/src/zbits.rs
+++ b/crates/mspartan/src/zbits.rs
@@ -256,6 +256,53 @@ impl<'a> ZLazy<'a> {
         self.w.bit(u, j)
     }
 
+    /// Original binary window in the native K bit basis, width1..128.
+    /// Reads at most two stored u128 words; no field-valued cube is built.
+    pub(crate) fn word_bits(&self, u: usize, column: usize, width: usize) -> u128 {
+        debug_assert!((1..=128).contains(&width) && column + width <= self.w.w_vars);
+        let word = u * self.w.row_words + column / 128;
+        let shift = column % 128;
+        let mut value = self.w.words[word] >> shift;
+        if shift != 0 && width > 128 - shift {
+            value |= self.w.words[word + 1] << (128 - shift);
+        }
+        if width < 128 {
+            value &= (1u128 << width) - 1;
+        }
+        value
+    }
+    pub(crate) fn same_source_and_point(&self, other: &Self) -> bool {
+        std::ptr::eq(self.w, other.w)
+            && self.log_q == other.log_q
+            && self.suffix == other.suffix
+            && self.challenges == other.challenges
+    }
+
+    /// Transpose at most128 original binary instances into one u128 per
+    /// witness column. This bounded binary matrix is never lifted to an
+    /// instances*columns F256 cube. Lane0 is the first instance. Public
+    /// suffix columns are supplied separately by the outer engine.
+    pub(crate) fn packed_columns128(&self, first: usize) -> (Vec<u128>, usize) {
+        let count = (self.w.rows - first).min(128);
+        let mut columns = vec![0u128; self.w.w_vars];
+        for lane in 0..count {
+            let row = (first + lane) * self.w.row_words;
+            for wi in 0..self.w.row_words {
+                let mut bits = self.w.words[row + wi];
+                let start = wi * 128;
+                if self.w.w_vars - start < 128 {
+                    bits &= (1u128 << (self.w.w_vars - start)) - 1;
+                }
+                while bits != 0 {
+                    let column = start + bits.trailing_zeros() as usize;
+                    columns[column] |= 1u128 << lane;
+                    bits &= bits - 1;
+                }
+            }
+        }
+        (columns, count)
+    }
+
     /// XOR the eq-weighted bits of instance `u` into `row`
     /// (row[j] ^= weight where bit(u, j) == 1): one instance's
     /// contribution to a block fold. Zero words skip whole stretches.
@@ -409,6 +456,7 @@ impl<'a> ZLazy<'a> {
 /// segment's contiguous bit window per instance (masked XOR accumulation,
 /// chunk-free: the accumulator is one segment row). Parallel over
 /// segments (disjoint outputs; pure XOR — deterministic).
+#[cfg(test)]
 pub(crate) fn fold_segment_w(
     w: &WitnessBits,
     eqw: &[F256],
@@ -662,4 +710,82 @@ mod tests {
             }
         }
     }
+    #[test]
+    fn packed128_columns_match_logical_bits_with_poisoned_tail() {
+        let mut rng = XorShift::new(0x128c01);
+        for (log_q, width) in [(3usize, 17usize), (8, 129), (9, 256)] {
+            let q = 1usize << log_q;
+            let rows: Vec<_> = (0..q).map(|_| rand_bits(&mut rng, width)).collect();
+            let original = WitnessBits::from_bits(&rows, width);
+            let mut words = original.words.clone();
+            if width % 128 != 0 {
+                for row in 0..q {
+                    words[row * original.row_words + original.row_words - 1] |=
+                        u128::MAX << (width % 128);
+                }
+            }
+            let bits = WitnessBits::from_packed(words, original.row_words, q, width);
+            let view = ZLazy::new(&bits, vec![K::ZERO; width], log_q);
+            for first in [0, q.saturating_sub(4), if q > 128 { 128 } else { 0 }] {
+                let (columns, count) = view.packed_columns128(first);
+                assert_eq!(count, (q - first).min(128));
+                assert_eq!(columns.len(), width);
+                for col in 0..width {
+                    for lane in 0..128 {
+                        let expected = if lane < count {
+                            rows[first + lane][col]
+                        } else {
+                            0
+                        };
+                        assert_eq!(((columns[col] >> lane) & 1) as u8, expected);
+                    }
+                }
+            }
+        }
+    }
+
+    #[test]
+    fn full_field_instance_fold_restriction_equals_every_segment_refold() {
+        let mut rng = XorShift::new(0x5e6f01d);
+        let rows: Vec<_> = (0..256).map(|_| rand_bits(&mut rng, 256)).collect();
+        let w = WitnessBits::from_bits(&rows, 256);
+        let mut view = ZLazy::new(&w, vec![K::ZERO; 256], 8);
+        for _ in 0..8 {
+            view.bind(F256 {
+                lo: K(rng.next_u64() as u128),
+                hi: K(rng.next_u64() as u128 | 1),
+            });
+        }
+        let eqw = view.eq_weights();
+        let folded = view.fold_all_w();
+        for log_len in 0..=8 {
+            for start in (0..256).step_by(1 << log_len) {
+                assert_eq!(
+                    &folded[start..start + (1 << log_len)],
+                    fold_segment_w(&w, &eqw, log_len, start)
+                );
+            }
+        }
+    }
+    #[test]
+    fn binary_word_windows_match_bits_for_cross_word_and_128_bit_slices() {
+        let mut rng = XorShift::new(0x7712);
+        let rows: Vec<_> = (0..8).map(|_| rand_bits(&mut rng, 300)).collect();
+        let witness = WitnessBits::from_bits(&rows, 300);
+        let view = ZLazy::new(&witness, vec![K::ZERO; 300], 3);
+        for row in 0..8 {
+            for first in [0, 1, 63, 64, 127, 128, 171] {
+                for width in [1, 2, 63, 64, 65, 127, 128] {
+                    if first + width > 300 {
+                        continue;
+                    }
+                    let mut expected = 0u128;
+                    for bit in 0..width {
+                        expected |= (rows[row][first + bit] as u128) << bit;
+                    }
+                    assert_eq!(view.word_bits(row, first, width), expected);
+                }
+            }
+        }
+    }
 }
```
