# attack-commit — K2+K4 landed results (gate 1792931094, beelink2, aa1c9f1)

ALL GREEN:
- full `cargo test`: RC=0, 57 "test result: ok" lines (incl. new pins
  shift_butterfly_matches_rec, addmul_slice_matches_elementwise,
  eval_positions_matches_eval_into — the last after TWO gate-caught bugs:
  an E0499 double-mutable-borrow and the g-split hi-target re-base; the
  byteid "IDENTICAL" in the prior battery was VOID (both sides RC=2,
  binaries unbuilt) — re-run here is real: base=0 new=0 lists, identical).
- `scripts/byteid.sh` A/B c934a28 (K1-only) vs aa1c9f1 (K1+K2+K4):
  **BYTEID_IDENTICAL**.
- selfcheck RC=0.
- BENCH_EXT mu=20 at HEAD: interp 0.40 s / eval 4.06 s / full 4.52 s
  (538 ns/out-el 1-thr; the same binary measured 11.72 s full under a
  contended window earlier — 2.6x host-contention band on 1-thr walls).

Leg at e18 (K4 visible): commit 19.98 s (cpu/wall 7.39; enc split extend
15.78 s / absorb 0.43 s), **open_rows 9.39 s (cpu/wall 9.46) vs 18.15 s
at K1-only = ~1.93x wall on the open leg** (matches the K4 model: the
pruned descent answers 149 targets instead of a full second extend).
e16 commit 4.38 s (cpu/wall 6.50). Roots byte-stable across all runs.

## Kernel probe surprise (acted on)

kern:mul (scalar K::mul loop) = 4.31 ns/mul (231.8 Mmul/s) on this run;
kern:addmul (my VPCLMULQDQ 2-lane kernel) = 6.73 ns/mul — **1.56x SLOWER
per mul**: on this Zen5-class core each 256-bit vpclmul is a double-pumped
2-uop and the fold chain adds serial latency; the scalar loop pipelines
near-perfectly. Dispatch flipped to the scalar-batched path (one
target_feature call per slice: still removes the per-element call overhead
and lets LLVM unroll) at 56e31f5; the VPCL kernel stays in-tree, pinned by
test, for future cores / a 2-pair-interleave attempt.
