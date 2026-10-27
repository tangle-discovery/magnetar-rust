# kernel-parity — measured result tables (s17, 2026-10-27)

Branch runs/magnetar-rust-20261022a/supervised-manager-7cf8a8d2e9ca @ 3902b68
(kernel d8bbda4 + battery 3902b68). Base: 0c2e71d (rc10-class). All
measurements through beelink-gate; gate IDs cited per table. The kernel:
`tensor_butterfly_into[_par]` (crates/mpcs/src/rs.rs), derivation at
pages/magnetar-rust/work/prove-rate/kernel-parity/00-derivation.md.

## 1. Kernel A/B — same-process, in-binary old-kernel replica (decision grade)

`commit-bench --tensorbf --mu 16 19 20` (pass1/pass2, two windows), gate
beelink2-0dc0217dcd91d0c11624dd17cbef28a5. "old" = verbatim replica of the
0c2e71d Tensor arm (staging + DIET#16 leaf loop: per-coset Taylor shift +
eval_into descent); "new1" = tensor_butterfly_into 1 thread; "new4" = the
parallel variant, 4 threads. muls/el: analytic (old formula
(mu-1)mu/8 + (1-2^-e)mu/2; new = exact walk count, sks single-bit regime
asserted by `sks_consts_all_single_bit`).

| shape | old ns/el (p1/p2) | new1 ns/el (p1/p2) | 1-thr speedup (p1/p2) | new4 ns/el (best) | old muls/el | new muls/el | mul-model |
|---|---|---|---|---|---|---|---|
| mu16 lir3 | 163.7 / 135.8 | 22.3 / 23.4 | 7.34x / 5.81x | 18.7 | 37.0 | 7.88 | 4.70x |
| mu16 lir2 | 145.5 / 179.1 | 21.1 / 22.3 | 6.88x / 8.02x | 21.5 | 36.0 | 7.75 | 4.65x |
| mu19 lir3 | 192.8 / 208.9 | 44.2 / 41.8 | 4.36x / 5.00x | 27.8 | 51.1 | 9.38 | 5.45x |
| mu19 lir2 | 192.3 / 184.4 | 40.6 / 45.2 | 4.73x / 4.08x | 24.6 | 49.9 | 9.25 | 5.39x |
| mu20 lir3 | 212.2 / 222.0 | 44.7 / 55.6 | 4.75x / 3.99x | 28.9 | 56.2 | 9.88 | 5.70x |
| mu20 lir2 | 208.8 / 225.1 | 45.6 / 48.0 | 4.57x / 4.69x | 29.4 | 55.0 | 9.75 | 5.64x |

Anchor check: the old side reproduces s6 kk4's 182.6-255.2 ns/el band at
mu19. Sanity line asserted in-binary (butterfly == old path at mu10 lir3).
The new muls/el sit slightly UNDER mu/2 (zero-twiddle blocks: paths whose
g_l(w) = 0 skip the CLMUL entirely — MULMODEL evidence lines).

## 2. Engine stage + whole-prove — paired base/head rungs

Four-numbers rung (gate beelink1-01c16ae0bf3cd9e06817fa0b0b709135,
fibonacci-scale, sustained PSI(avg300) 22-27 disclosed; harness waits for
quiet but the slice stayed busy):

| scale | side | wall ms | CPU s | pcs:commit s | pcs:batch s | vs:outer s | proof B | peak RSS B | cyc/s |
|---|---|---|---|---|---|---|---|---|---|
| e16 | base | 12,789 | 61.14 | 0.916 | 2.706 | 2.590 | 738,076 | 1,633,439,744 | 5,124 |
| e16 | head | 13,377 | 62.36 | 0.549 | 2.969 | 2.722 | 738,076 | 1,633,570,816 | 4,899 |
| e18 | base | 54,806 | 331.30 | 5.021 | 4.968 | 11.429 | 781,300 | 2,677,669,888 | 4,783 |
| e18 | head | 66,495 | 327.70 | 2.964 | 4.898 | 19.401 | 781,300 | 2,677,366,784 | 3,942 |

- pcs:commit (the changed stage): e16 1.67x, e18 1.69x FASTER — the
  engine-level measurement of the kernel. vs:outer/batch walls on this
  slice are contention noise (untouched code, PSI-swinging; e18 head
  vs:outer 19.4 vs base 11.4 is the same artifact class the approaches
  page documents).
- whole-prove CPU e18: 1.011x at this slice — but the interleaved N=2
  same-job run (gate beelink2-027b508b38e1178cf6d4a49e26a898f4) reads
  base 357.5 -> head 334.1 = 1.070x (head faster BOTH paired rounds:
  356.4->330.2, 358.7->338.1; PSI disclosed per round). e18 CPU pairs
  across all 3 jobs: head faster 3/3.
- e16 interleave (gate beelink1-491f70986d19326aad2f8c3f770ebca5, N=3):
  medians INVALID (contention swung INSIDE head run2: PSI 0.36->8.82;
  untouched stages read 0.63-0.74x "slower"); quietest pair base 73.3 ->
  head 66.5 CPU. Disclosed as inconclusive.

## 3. Byte identity (4 layers, 3 separate gate jobs)

- in-binary equality asserts: commit-bench sanity + pins (gate above).
- byteid 51/51 rows IDENTICAL vs 0c2e71d, real isolated per-side binaries
  (gates beelink2-459f084d531e92e44d740e6dec70fec6,
  beelink2-0dc0217dcd91d0c11624dd17cbef28a5).
- proof sha IDENTICAL base-vs-head per scale on EVERY prove round of the
  interleaved e16 (N=3) and e18 (N=2) rungs and the four-numbers rung.
- full battery BATTERY-GREEN: build, 57 test-ok lines, kernel pins 3/3 +
  MULMODEL, sks-single-bit, selfcheck 14/14, byteid, cleanup verified.

## 4. Prediction audit (model vs silicon)

- muls/element: predicted mu/2 (9.5 @19, 10 @20); measured 9.25-9.88
  (slightly under: zero-twiddle skips). Old side measured 49.9-56.2 ==
  the derivation's formula exactly. MODEL HOLDS.
- ns/element at mu19 1-thr: predicted [66, 100] from the 2.9-5.27 ns/mul
  band; measured 40.6-45.2 — OUTSIDE the interval on the FAST side:
  effective mul rate ~3.2-3.7 ns/mul and the non-mul residue SHRANK vs
  the old kernel (single in-place array, no node scratch / no staging
  copies). The model was conservative in the good direction.
- extend-kernel speedup 4.36-4.75x at mu19/20 (ledger item 7 projected
  2.5-4x: landed above the projection); commit-stage 1.67-1.69x (the
  SHA absorb+tree is now the leg's wall, not the extend).

## 5. What remains on this path

1. Small-block levels (stride < 16) run scalar non-batched CLMULs — an
   ILP unroll or wider dispatch could shave a further ~10-20% of kernel
   wall (the K2 break-even was measured at stride 16).
2. The commit leg's residue is now absorb+tree (SHA-bound): at e18 the
   leg reads ~3.0 s with the extend no longer dominant — multi-buffer
   SHA-NI (ledger's skipped list) is the leg's next lever.
3. Whole-prove upside at e16-e18 is bounded by the leg's CPU share
   (1.5-9% of wall there); the kernel's value concentrates at e21+
   where commit was 44% of prove wall — projected ~1.2x on e21+ proves.
4. The open leg (K4 eval_positions) still runs the g-split descent;
   the same twist trick applies to pruned multi-point evaluation
   (future work, unowned).
