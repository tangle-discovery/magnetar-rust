# 03 — s12 salvage: W1/W2 honest verdicts (measured-true, both kernels)

Owner lineage: s7 attack-sumcheck (dead, host restart) → s11 salvage (dead
mid-validation; its 18-commit cherry-pick series survived on branch
`runs/magnetar-rust-20261022a/supervised-manager-f67216d85a10`) → **s12
salvage-2 (supervised-manager-2b32513d1d05), 2026-10-26/27.**

- Branch HEAD: `a9b6f3b` on `runs/magnetar-rust-20261022a/supervised-manager-2b32513d1d05`
  = main `22e2b5b` (rc6-class: Route A + DIET#1 + DIET#16v2) + 18 salvaged
  commits + salvage instrumentation/re-pin fixes.
- A/B base: `22e2b5b` (the fork point). Every earlier base (ec55dbe, d8fce12)
  is VOID for byteid: main moved proofs by design since (DIET#1 vk/proof
  bytes). W1/W2 are byte-identical kernels, so HEAD-vs-22e2b5b diff must be
  EMPTY — and is, at three independent layers (see gates below).

## Verdicts (one line each)

- **W1 word-batched bit reads (pcs:batch): MEASURED-TRUE.** Stage wall
  e16 **1.787x** (11.926→6.673 s), e18 **1.143x** (24.839→21.722 s); medians
  of N=3 interleaved same-job A/B, proofs byte-identical every run.
- **W2 fused outer instance rounds (vs:outer): MEASURED-TRUE.** Stage wall
  e16 **1.403x** (12.212→8.702 s), e18 **1.251x** (46.610→37.253 s); same
  instrument, byte-identical every run. Below s7's "roughly halve the
  accum" hope (~1.8x ideal) — real but the fusion recovers ~40-55% of the
  duplicated work, not all of it.
- Combined whole-prove CPU: e16 **1.140x** (100.74→88.38 s), e18 **1.113x**
  (438.99→394.34 s). Whole-prove WALL: e16 50.8→46.2 s (1.10x); e18 wall
  flat (206.5→209.6 s, 0.985x) under PSI 1.6-9.6 with one starved run —
  CPU-seconds are the honest basis at e18.

## The A/B instrument (and the three traps it had to kill)

`scripts/s12-ab-interleave.sh`: ONE job builds base (isolated worktree,
own `CARGO_TARGET_DIR` — env-trap audited) and HEAD, then runs
base,head × N back-to-back alternating, per-prove PSI disclosure, per-run
proof-sha byteid assert, per-side medians. Per-stage walls from
`[c3-timing]` marks (present in both binaries); stage parse asserted
nonempty (RAW lines dumped per run).

1. **Cross-job walls die on regime mismatch.** Split per-side jobs landed
   in different contention regimes: base e16 346.8 s wall / 300.3 CPU-s at
   PSI~52 (spin-inflated) vs head e16 63.5 s / 91.9 CPU-s quiet (gates
   1793050453 / 1793051973). Face-value comparison said head 1.15x SLOWER
   — pure artifact. Interleaving in one job is the only honest shape.
2. **Instrumentation asymmetry biases A/Bs.** The baseline harness set
   `MAGNETAR_MOSAIC_DEBUG=1`; on base-class code (without s7's gating
   commit c839df5) `=1` runs the heavy DUP-DIAG/STAGECLAIMVAL MLE scans
   inside pcs:build_g (~215 s at e16 here; s7 measured 392 s contended).
   First interleaved run showed base 302 CPU-s vs head 85 CPU-s — a 3.5x
   gap W1/W2 cannot cause. Fixed: harness leaves the var UNSET by default
   (`MOSAIC_DEBUG_LVL` opt-in for geometry-only runs). The v2 "blind" run
   (no timing env at all, due to trap 3) had already confirmed the
   cleaned whole-prove numbers: head faster 3/3 paired rounds.
3. **A comment inside a backslash continuation silently drops the whole
   env prefix.** My harness edit put `#`-lines under
   `MAGNETAR_TIMING=1 ... \`, so bash dropped MAGNETAR_TIMING/VSR/
   ROUND_TIMING and the v2 run proved blind (valid whole-prove numbers,
   no stage marks). Fixed; the RAW-line dump per run now doubles as the
   "instrumentation actually engaged" assertion.

## Evidence (raw gate IDs)

| gate | what | EVIDENCE lines |
|---|---|---|
| 1793043574-0ea9b9be1e2d | build offline-locked + full workspace tests @ e2e9132 | `S12T-PASS`; `ok-bins=57 failed-bins=0 failed-tests=0 errors=0`; `W2 pin (fused==separate) + 3 W1 blockwise pins` |
| 1793045335-4e2515f478b6 | byteid A/B, base 22e2b5b vs HEAD e2e9132 | `byteid IDENTICAL (68/68 lines, 22e2b5b vs HEAD)`; `PASS=14 FAIL=0` selfcheck; base worktree retention-checked (removed_bytes=128,284,289) |
| 1793050453 / 1793051973 | split base/head walls e16 (regime-mismatch evidence; superseded) | stage walls under mismatched regimes; `BASE_PROOF_SHA e16 68e135c0…` = `HEAD_PROOF_SHA e16 68e135c0…` (scale-level byteid at e16) |
| 1793055958-c2140ad2c614 | **e16 interleaved A/B, N=3, @ a9b6f3b** | verdict block below; `byteid e16: IDENTICAL (1 distinct shas)` — 6/6 runs sha `68e135c0665466bfe6721f32aa269f9823d706888c53ffe3a72f28949ccf1d87` |
| 1793057643-bcfbc72f04c6 | **e18 interleaved A/B, N=3, @ a9b6f3b** | verdict block below; `byteid e18: IDENTICAL` — 6/6 runs sha `34afff1b9aea5888435ab0f043809e26e41dc8185a260ed70dfeb7e997decf8d` |

(Also: 1793046726 exit 124 — the e16+e18 combined base-walls job killed at
the 2700 s hold limit under PSI~50; the per-scale split followed, then the
interleave superseded both. 1793052643 exit 1 — the MOSAIC_DEBUG-biased
first interleave, byteid 6/6 IDENTICAL, walls discarded. 1793056749 —
session-interrupted mid-run, output unrecoverable, resubmitted as 1793057643.)

## e16 A/B (fibonacci-scale, T=2^16; medians of 3; gate 1793055958)

| side | wall ms | CPU s | pcs:batch s | vs:outer s | prove_vs s |
|---|---|---|---|---|---|
| base 22e2b5b | 50,768 | 100.74 | 11.926 | 12.212 | 12.389 |
| head a9b6f3b | 46,201 | 88.38 | 6.673 | 8.702 | 8.911 |
| head speedup | 1.100x | **1.140x** | **1.787x (W1)** | **1.403x (W2)** | 1.390x |

Per-run (psi pre→post; full TSV committed at `ab-e16.tsv`): base CPU
100.7/101.6/96.5 vs head 93.4/87.6/88.4 — head faster in all 3 paired
rounds. Stage walls: W1 head 6.7/5.9/12.9 vs base 11.9/15.2/11.4; W2 head
8.7/7.9/16.3 vs base 14.1/12.2/6.0 (r3 scrambled by a PSI bump; medians
robust).

## e18 A/B (fibonacci-scale, T=2^18; medians of 3; gate 1793057643)

| side | wall ms | CPU s | pcs:batch s | vs:outer s | prove_vs s |
|---|---|---|---|---|---|
| base 22e2b5b | 206,508 | 438.99 | 24.839 | 46.610 | 47.698 |
| head a9b6f3b | 209,631 | 394.34 | 21.722 | 37.253 | 37.499 |
| head speedup | 0.985x (flat) | **1.113x** | **1.143x (W1)** | **1.251x (W2)** | 1.272x |

Per-run: base CPU 433.3/451.0/439.0 vs head 394.3/390.0/417.7 — head
faster 3/3. Wall medians flat: base runs 184.7/289.6/206.5 vs head
209.6/185.2/236.8; PSI 1.65-9.60 through all six proves (one starved run
noted by the gate). Stage walls noisier (W1 base r3 40.8 outlier, head r1
49.6 outlier) — medians still clean.

## Four-number reporting (raised bar)

| | prove wall | proof bytes | verify | peak RSS |
|---|---|---|---|---|
| e16 base | 50.8 s (median) | 738,076 B | unchanged (proof bytes identical; verify code untouched) | unchanged (byte-identical memory args; DIET#1 rung-B measured RSS flat for byte-identical kernels) |
| e16 head | 46.2 s (median) | 738,076 B (sha 68e135c0…) | " | " |
| e18 base | 206.5 s wall / 439.0 CPU-s | 780,288 B (= 762 KiB class; sha 34afff1b…) | " | " |
| e18 head | 209.6 s wall / 394.3 CPU-s | same (sha equal) | " | " |

Cycles/s contribution (fib): e16 whole-prove 1,291→1,419 cyc/s wall basis
(+9.9%); e18 CPU basis 597→665 cyc/CPU-s (+11.3%), wall basis flat at
~1,250-1,270 (PSI noise). Per-stage wall share paid: at e16 W1 cuts 5.25 s
(10.3% of base wall) and W2 3.51 s (6.9%); at e18 W1 cuts 3.12 s (1.5%)
and W2 9.36 s (4.5%).

## Attribution notes (why the gains decay e16→e18)

- W1 rewrites the bit-round paths + k_mat materialization (rounds 0-4);
  at e16 the post-DIET#1 geometry (l=29, comps=58, sum 2^li=482 M,
  claims_weight=2.65 G — gate 1793050453) still spends ~half the batch
  stage there; at e18 the stage shifts toward tab rounds (2 F256 muls per
  pair, memory-bound) that W1 does not touch — hence 1.787x → 1.143x.
  Next lever on this stage is the tab-round mul path (W3 VPCL was measured
  dead on this silicon — scalar PCLMUL stands), not more bit-read work.
- W2 shares the per-pair z materialization and single-passes u0/u1 level-0
  walks. s7's e16-contended attribution had instance phase = 95% of
  vs:outer with accum ~45-50%; the fused form recovers part of it
  (1.403x/1.251x observed vs ~1.8x ideal). The residual is the per-engine
  matvec row walks themselves (Bin nnz 17,005 × union 4,541) — the next
  lever is sparse-driver work (paper-parity move #5), not more fusion.

## Overlap warning for root (merge-time decision)

s13's unmerged `diet12 fused twin z-walk` (commit ce631c0, seen as the
previous Beelink checkout: "ONE shared instance-phase z-walk … pin
sparse_outer_twin_fused_matches_pair … virtual.rs lockstep drives
round_polynomial_twin") implements the SAME idea as W2 through a
different entry point (twin z-walk feeding separate engines vs W2's
fused round_polynomial_pair). It is NOT in main 22e2b5b (verified:
not an ancestor; this A/B's base is clean of it). Root should pick ONE
at merge; the two are near-duplicates by design intent.

## Rerun

```bash
# battery: build + all pins + full tests
beelink-gate -- bash scripts/s12-salvage-test.sh
# byte-identity A/B (17 guests + 2 scale rows, 4096 cyc)
beelink-gate -- bash scripts/w1-byteid-phase.sh          # BASE_SHA=22e2b5b default
# stage-wall A/Bs (the verdict instrument)
beelink-gate -- env POINTS=16 N=3 bash scripts/s12-ab-interleave.sh
beelink-gate -- env POINTS=18 N=3 bash scripts/s12-ab-interleave.sh
```

Expected: `S12T-PASS` (57 ok-bins), `W1AB-PHASE1-PASS` (byteid IDENTICAL
68/68), `S12AB-PASS` with the verdict table printing head 1.7-1.8x
pcs:batch / 1.4x vs:outer at e16 and 1.14x / 1.25x at e18, byteid
IDENTICAL per run.
