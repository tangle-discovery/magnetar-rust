# attack-sumcheck baseline — e16 measured (mission step 1, gate 1792929852 @ a3bf9dc)

Guest fibonacci-scale e16 (T=2^16 padded, l=30 G table), slice contended
(RUSAGE_CPU_S 387.6 vs RUSAGE_WALL_MS 555,708 -> ~0.7 core effective; PSI high
from neighboring gate jobs). Structure is decision-grade; absolute walls need
the quiet re-run (queued). e18 attempt TEMPFAILed twice on slot cancellation
(preprocess done; prove pending a free slot).

## Geometry (PBATCH + [vsr] engine lines, e16)

- G table: l=30 (log2 T + 14), 60 components, sum 2^li = 750,911,552 (~2^29.5
  into a 2^30 table); component sizes 2^6..2^27, bulk at 2^21..2^25.
- pcs:batch claims: 315, claim_weight = 2,917,073,024 (~2.7x the table size);
  claims per component max 40. k_mat = max(2, 30-25) = 5 -> rounds 0-1 bit
  rounds, 2-4 streaming, 5-29 tab rounds (tab cap 2^25 entries).
- vs:outer: s=16 instance rounds + log_m=14 row rounds, m=16,384.
  - engine Bin: all-bool mats, nnz 8506+4488+4011 = 17,005, union_rows 4,541.
  - engine Fld: K mats, nnz 1709+1802+1478 = 4,989, union_rows **31** (tiny).

## Stage walls (contended e16, run 2; run 1 [~1.3 core] in parens where taken)

| stage | wall s | notes |
|---|---|---|
| pcs:build_g | 392.6 (227.8) | **INVALID as engine signal**: run 2 = MOSAIC_DEBUG=1's then-included DUP-DIAG/STAGECLAIMVAL MLE scans (now gated =2, commit c839df5); not this attack's stage |
| pcs:commit | 13.07 | attack-commit's stage |
| **pcs:batch** | **29.99** (10.39 run 1) | below |
| pcs:ringswitch | 3.19 | adjacent (separate engine) |
| **vs:outer** | **~23.2** (4.72 run 1) | sum of [vsr] rounds below |
| prove_vs total | 23.5+minner | minner+prep ~0.2 s at e16 |
| whole prove | 555.7 wall / 387.6 CPU | contention-inflated |

## pcs:batch per-round walls ([mpcs-round] bw:rK, contended e16)

r0 1.268 | r1 1.290 | r2 1.370 | r3 1.515 | **r4 9.346** | r5 4.586 | r6 2.658
| r7 1.810 | r8 1.609 | r9 1.321 | r10 0.669 | r11 0.943 | r12 0.277 | r13
0.443 | r14 0.413 | r15-20 ~0.006 ea | r21 0.275 | r22-29 ~0.01. Sum ~30.0.

Reading:
- r4 = streaming round k=4 PLUS the k_mat tab materialization (the transition
  runs inside round 4's advance, mosaic.rs:1052-1084 before the r4 end mark):
  materialize walks every component's 2^li source bits once via per-bit `pbit`
  calls + conditional F256 adds (~7.5e9 bit reads at e16) — the single most
  expensive op in the stage (~8 of the 9.3 s).
- r0-r3 bit/streaming rounds ~5.4 s: claim_weight-proportional `pbit` loops.
- r5-r14 tab rounds ~15.2 s: 2 F256 muls/pair + tab reads (mul/memory bound);
  r15+ trivial (small comps only).

## vs:outer per-round walls ([vsr], contended e16; two lines per level = Bin,Fld)

instance len 2^30: 4.489 / 0.558 | 2^29: 2.870 / 1.209 | 2^28: 3.115 / 1.576 |
2^27: 1.035 / 0.747 | 2^26: 0.591 / 0.526 | 2^25: 0.539 / 0.265 | 2^24: 0.329 /
0.223 | 2^23: 0.182 / 0.436 | 2^22: 0.353 / 0.134 | 2^21: 0.109 / 0.091 |
2^20: 0.084 / 0.125 | 2^19: 0.080 / 0.107 | 2^18: 0.687 / 0.086 | 2^17: 0.223 /
0.303 | 2^16: 0.072 / 0.120 | 2^15: 0.073 / 0.111. Row phase ~0.84 / 1.05 total.
Instance phase = 95% of the stage.

Attribution (deltas between engines; Fld's lin walk is tiny at union=31):
- ~50% accum (per-pair z re-materialization from bits, DUPLICATED across the
  two lockstep engines — same z bits, same eq weights, different matrices),
- ~35% Bin engine's bool lin walks (level-0 round alone 4.5 s: 2^15 pairs x
  4,541 union rows x 6 `lin_bit` walks, bit-extraction per entry per matrix),
- ~15% eq/Karatsuba muls + row phase + binds.

## Decisions (drives step 2, all byte-identical)

1. **W1 word-batched bit reads (pcs:batch)**: materialization + streaming +
   r0/r1 inner loops read bits via per-bit `pbit` calls; contiguous ranges ->
   word-at-a-time set-bit iteration. Targets ~13 s of the 30 s (r4 mat ~8 s,
   r2-r4 streaming ~3 s, r0/r1 ~2.5 s).
2. **W2 fused outer instance rounds (vs:outer)**: share the accum
   materialization between Bin/Fld engines + single-pass u0/u1 bit extraction
   in level-0 walks. Targets ~8 s of the 23 s.
3. **W3 VPCLMULQDQ F256 mul (both)**: adopt/extend s6 attack-commit's K2 kernel
   to the tower mul used by tab rounds/row phase. Targets the ~15 s mul-bound
   tab block (~1.3-1.5x there).
4. Deferred: incremental per-chunk accum binding (replaces per-round re-fold
   with one bind pass per round) — revisit if accum still dominates at e18/e20
   after W2.

rerun: beelink-gate -- bash scripts/sumcheck-baseline.sh --points "16 18" --tag baseline
