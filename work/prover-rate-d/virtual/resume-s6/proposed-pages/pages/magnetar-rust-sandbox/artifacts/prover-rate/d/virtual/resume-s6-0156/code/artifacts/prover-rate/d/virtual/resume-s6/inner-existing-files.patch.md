---
kind: evidence
---
# artifacts/prover-rate/d/virtual/resume-s6/inner-existing-files.patch

Source `84ce12f0`; sha256 `d201c3fd45b5a80755a4429cdd2b9b67c8bbec26c56b2124cbd88e8f40a0b92a`. This is checked partial source; root retains integration authority.

```diff
diff --git a/crates/mspartan/src/lib.rs b/crates/mspartan/src/lib.rs
index e051412f..b245ec68 100644
--- a/crates/mspartan/src/lib.rs
+++ b/crates/mspartan/src/lib.rs
@@ -23,6 +23,7 @@ use mfield::tower256::F256;
 use mfield::K;
 
 pub mod consumer;
+mod inner_columns;
 pub mod r1cs;
 mod packed_linear;
 pub mod projection_consumer;
diff --git a/crates/mspartan/src/virtual.rs b/crates/mspartan/src/virtual.rs
index cfe26cad..3599539e 100644
--- a/crates/mspartan/src/virtual.rs
+++ b/crates/mspartan/src/virtual.rs
@@ -206,7 +206,6 @@ pub fn virtual_spartan_prove<S: ChallengeSource>(
     let s = dual.log_q();
     let log_m = dual.log_m();
     let n = s + log_m;
-    let m = 1usize << log_m;
     if layout.log_cols() != log_m - 1 {
         return Err(SpartanError::BadLayout);
     }
@@ -347,54 +346,11 @@ pub fn virtual_spartan_prove<S: ChallengeSource>(
     if let Eng::Sparse(e) = &mut engines[1] {
         let _ = e.take_folded_z(); // symmetric engine state (same value)
     }
-    let mut m_batch = vec![F256::ZERO; m];
-    {
-        // the six folded matrices, then the alpha combination parallel over
-        // columns (disjoint writes; pure function of the tables per i)
-        let tables: Vec<Vec<F256>> = [Rel::Bin, Rel::Fld]
-            .iter()
-            .flat_map(|t| {
-                let rel = dual.rel(*t);
-                let rr = &rrow[*t as usize];
-                MATS.iter()
-                    .map(move |&which| rel.base.eval_row_fold(which, rr))
-                    .collect::<Vec<_>>()
-            })
-            .collect();
-        let alphas: [F256; 6] = {
-            let mut a = [F256::ZERO; 6];
-            for t in 0..2 {
-                for mi in 0..3 {
-                    a[t * 3 + mi] = alpha[t][mi];
-                }
-            }
-            a
-        };
-        let threads = crate::engine_threads().min(m.max(1));
-        let clen = m.div_ceil(threads).max(1);
-        let blocks: Vec<&mut [F256]> = m_batch.chunks_mut(clen).collect();
-        let tables = &tables;
-        std::thread::scope(|s| {
-            let mut handles = Vec::new();
-            for (bi, blk) in blocks.into_iter().enumerate() {
-                let alphas = &alphas;
-                handles.push(s.spawn(move || {
-                    let base = bi * clen;
-                    for (k2, slot) in blk.iter_mut().enumerate() {
-                        let i = base + k2;
-                        let mut acc = F256::ZERO;
-                        for (f, &a) in tables.iter().zip(alphas.iter()) {
-                            acc = acc + a * f[i];
-                        }
-                        *slot = acc;
-                    }
-                }));
-            }
-            for h in handles {
-                let _ = h.join();
-            }
-        });
-    }
+    // Alpha-weight the public sparse rows before accumulating columns.
+    // This visits every matrix entry while sharing each row kernel and
+    // avoiding six separate F256 column tables. The verifier below keeps
+    // its independent sparse matrix evaluation equations.
+    let m_batch = crate::inner_columns::batched_columns(dual, &rrow, &alpha, threads);
     // w part of z_fold (the eq(rinst)-fold of the witness bits) — take it
     // before z_fold moves into the inner engine (it is the vW claim input).
     let w_fold: Vec<F256> = (0..dual.bin.base.w_vars).map(|j| z_fold[2 * j]).collect();
diff --git a/crates/mspartan/src/inner_columns.rs b/crates/mspartan/src/inner_columns.rs
new file mode 100644
index 00000000..c5793602
--- /dev/null
+++ b/crates/mspartan/src/inner_columns.rs
@@ -0,0 +1,153 @@
+//! Build the Virtual Spartan inner matrix from its public sparse rows.
+//!
+//! Distribute alpha into the row weights before visiting matrix entries.
+//! This constructs one column table per relation instead of six matrix
+//! tables. Every source entry participates, independently of the witness.
+
+use crate::r1cs::{R1cs, MATS};
+use crate::virtual_spartan::DualRelations;
+use mfield::{tower256::F256, K};
+
+fn relation_columns(base: &R1cs, point: &[F256], alpha: &[F256; 3]) -> Vec<F256> {
+    let eq = mpoly::eq_table256(point);
+    let mut out = vec![F256::ZERO; base.m()];
+    for (which, &alpha) in MATS.iter().zip(alpha) {
+        let entries = &base.mat(*which).entries;
+        let mut first = 0;
+        while first < entries.len() {
+            let row = entries[first].0;
+            let weight = eq[row as usize] * alpha;
+            let mut end = first + 1;
+            while end < entries.len() && entries[end].0 == row {
+                end += 1;
+            }
+            for &(_, column, coefficient) in &entries[first..end] {
+                // Multiplication by an embedded K coefficient preserves BOTH
+                // F256 halves; neither row points nor alpha are truncated.
+                let value = if coefficient == K::ONE {
+                    weight
+                } else {
+                    F256 {
+                        lo: weight.lo * coefficient,
+                        hi: weight.hi * coefficient,
+                    }
+                };
+                out[column as usize] = out[column as usize] + value;
+            }
+            first = end;
+        }
+    }
+    out
+}
+
+pub(crate) fn batched_columns(
+    dual: &DualRelations,
+    points: &[Vec<F256>; 2],
+    alpha: &[[F256; 3]; 2],
+    threads: usize,
+) -> Vec<F256> {
+    let (mut bin, fld) = if threads > 1 {
+        std::thread::scope(|scope| {
+            let bin = scope.spawn(|| relation_columns(&dual.bin.base, &points[0], &alpha[0]));
+            let fld = relation_columns(&dual.fld.base, &points[1], &alpha[1]);
+            (bin.join().expect("inner binary row worker panicked"), fld)
+        })
+    } else {
+        (
+            relation_columns(&dual.bin.base, &points[0], &alpha[0]),
+            relation_columns(&dual.fld.base, &points[1], &alpha[1]),
+        )
+    };
+    for (out, value) in bin.iter_mut().zip(fld) {
+        *out = *out + value;
+    }
+    bin
+}
+
+#[cfg(test)]
+mod tests {
+    use super::*;
+    use crate::r1cs::SparseMat;
+    use crate::simd::SimdR1cs;
+
+    fn next(seed: &mut u64) -> F256 {
+        let mut word = || {
+            *seed ^= *seed << 13;
+            *seed ^= *seed >> 7;
+            *seed ^= *seed << 17;
+            *seed
+        };
+        F256 {
+            lo: K(word() as u128 | (word() as u128) << 64),
+            hi: K(word() as u128 | (word() as u128) << 64),
+        }
+    }
+
+    #[test]
+    fn source_row_batch_matches_independent_six_tables_and_matrix_evaluations() {
+        let mut seed = 0x95f051e5u64;
+        for log_m in 1..=7 {
+            let m = 1usize << log_m;
+            for case in 0..8 {
+                let mut build = || {
+                    let matrices: [SparseMat; 3] = std::array::from_fn(|mi| {
+                        let mut entries = Vec::new();
+                        for row in 0..m {
+                            for j in 0..=mi {
+                                let value = next(&mut seed).lo;
+                                if (row + j + case) % 5 != 0 {
+                                    entries.push((
+                                        row as u32,
+                                        ((row * 7 + j * 3) % m) as u32,
+                                        if case % 2 == 0 { K::ONE } else { value },
+                                    ));
+                                }
+                            }
+                        }
+                        SparseMat::from_entries(m, m, entries)
+                    });
+                    let [a, b, c] = matrices;
+                    R1cs::new(a, b, c, m / 2, m / 2 - 1).unwrap()
+                };
+                let dual = DualRelations::new(
+                    SimdR1cs::new(build(), 1).unwrap(),
+                    SimdR1cs::new(build(), 1).unwrap(),
+                )
+                .unwrap();
+                let points: [Vec<F256>; 2] =
+                    std::array::from_fn(|_| (0..log_m).map(|_| next(&mut seed)).collect());
+                let mut alpha = std::array::from_fn(|_| std::array::from_fn(|_| next(&mut seed)));
+                if case == 0 {
+                    alpha[0] = [F256::ZERO; 3];
+                }
+                if case == 1 {
+                    alpha[1][1] = F256::ONE;
+                }
+                let mut expected = vec![F256::ZERO; m];
+                for (t, base) in [&dual.bin.base, &dual.fld.base].iter().enumerate() {
+                    for (mi, which) in MATS.iter().enumerate() {
+                        for (out, value) in expected
+                            .iter_mut()
+                            .zip(base.eval_row_fold(*which, &points[t]))
+                        {
+                            *out = *out + alpha[t][mi] * value;
+                        }
+                    }
+                }
+                let actual = batched_columns(&dual, &points, &alpha, 2);
+                assert_eq!(actual, expected, "log_m={log_m} case={case}");
+                assert_eq!(batched_columns(&dual, &points, &alpha, 1), expected);
+                let column_point: Vec<_> = (0..log_m).map(|_| next(&mut seed)).collect();
+                let direct = [&dual.bin.base, &dual.fld.base].iter().enumerate().fold(
+                    F256::ZERO,
+                    |acc, (t, base)| {
+                        MATS.iter().enumerate().fold(acc, |v, (mi, which)| {
+                            v + alpha[t][mi] * base.eval_m(*which, &points[t], &column_point)
+                        })
+                    },
+                );
+                assert_eq!(mpoly::fold_table256(&actual, &column_point), direct);
+            }
+        }
+    }
+}
```
