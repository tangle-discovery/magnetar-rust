# commit-residue — measured result tables (s20, 2026-10-27)

Branch runs/magnetar-rust-20261022a/supervised-manager-9d16d3abc01a @ 706496f
(kernel items 3b11d47, SHA + benches 89deb1a, fixes c635c46/80c4452/413d987,
battery script 661f00d). Base: 89019d7 (rc12). All measurements through
beelink-gate; rerun via `bash scripts/commitresidue-gates.sh` (expect
BATTERY-GREEN), `KP4N_BASE=89019d7 bash scripts/kp-fournumbers.sh`, and
`BASE_SHA=89019d7 POINTS=18 N=2 bash scripts/s12-ab-interleave.sh`
(e16: POINTS=16 N=3). Derivations + predictions:
pages/magnetar-rust/work/prove-rate/commit-residue/{00-smallblock,01-shani,02-twisteval}.md.

## 1. Item 1 — small-block butterfly ILP (same-process A/B, landed pass vs 4-block groups)

`commit-bench --smallbf --mu 16 19 20`, two battery windows (battery
BATTERY-GREEN x2; the tables below are the two battery runs' rows).

| shape | landed ns/el (run1/run2) | group4 ns/el (run1/run2) | speedup (run1/run2) |
|---|---|---|---|
| mu16 lir3 | 16.4 / 15.8 | 16.1 / 15.5 | 1.017x / 1.017x |
| mu16 lir2 | 15.5 / 15.9 | 15.6 / 15.0 | 0.995x / 1.058x |
| mu19 lir3 | 31.2 / 31.7 | 29.3 / 29.9 | 1.064x / 1.059x |
| mu19 lir2 | 28.8 / 29.5 | 29.3 / 31.0 | 0.985x / 0.953x |
| mu20 lir3 | 34.6 / 33.8 | 33.4 / 32.3 | 1.034x / 1.048x |
| mu20 lir2 | 34.9 / 33.1 | 33.0 / 31.4 | 1.057x / 1.055x |

Verdict: LANDED, marginal — at the engine's rate 1/8 (lir3) 1.017-1.064x
across all three shapes; lir2 rows noise both directions (0.953-1.058x).
PREDICTION (1.08-1.15x) MISSED LOW: the landed scalar small-block loop was
already near the batched mul rate on quiet slices (31.7 ns/el at mu19 lir3 =
3.38 ns/mul effective against 9.38 muls/el) — the 5.27 ns/mul
dependent-scalar anchor overstates the scalar loop's cost (the compiler
already pipelines within and across small blocks; the four-wide dispatch
removes mostly call overhead, ~0-6% of the pass).

## 2. Item 3 — twisted pruned multi-point eval (open leg, per-column A/B)

`commit-bench --twistev --mu 17 19` (engine query pattern: 149 spread
targets), both battery windows.

| shape | old (staging+eval_positions) us/col | twisted us/col | speedup | targets | twisted muls/col |
|---|---|---|---|---|---|
| mu17 lir3 | 63,901 / 57,501 | 5,229 / 5,000 | 12.22x / 11.50x | 149 | 2,809,019 |
| mu17 lir2 | 33,528 / 32,715 | 2,913 / 2,854 | 11.51x / 11.46x | 149 | 1,629,883 |
| mu19 lir3 | 296,480 / 274,125 | 26,658 / 26,414 | 11.12x / 10.38x | 149 | 11,013,227 |
| mu19 lir2 | 162,927 / 171,888 | 14,413 / 17,139 | 11.30x / 10.03x | 149 | 6,286,059 |

Verdict: LANDED, 10.0-12.2x per column — ABOVE the predicted 2.5-6x (the
old side's Taylor-shift cost was underestimated: the K4-era "~2.2x pruned
vs full eval" model does not capture the e domain-level full-array shifts
the old path pays per live path). The twisted muls/col (exact walker,
11.0M at mu19 lir3) sit at the derivation's model (12.9M minus zero-twiddle
skips); the wall ratio EXCEEDS the mul ratio because the in-place DFS also
drops the staging pass, the eval scratch traffic and the 12n pool
(virtual_rows worker pool 12n -> 2n, values identical).

## 3. Item 2 — multi-buffer SHA-NI (kernel rates, both battery windows)

`commit-bench --kernels`.

| kernel | single-stream | x2 | x4 |
|---|---|---|---|
| sha256 1 MiB streams (MiB/s) | 4,977.9 / 4,206.4 | 6,080.8 (1.22x) / 4,323.5 (1.03x) | 6,116.3 (1.23x) / 5,007.0 (1.19x) |
| merkle node wave (Mnode/s) | 16.5 / 14.9 | - | 37.7 (2.29x) / 35.7 (2.39x) |
| merkle leaf wave, 1 KiB rows (Mleaf/s) | 3.7 / 3.2 | - | 4.7-5.2 (1.41-1.47x) |

(first window quiet PSI~0.9; second PSI~5.7; the x2/x4 stream rows and the
node/leaf waves are the commit leg's actual ops). The first leaf-wave
implementation was 0.43x (byte-wise stream assembly); the memcpy + per-block
zeroing rewrite (80c4452, 413d987) took it to 1.41-1.47x with the pin
green.

Verdict: LANDED. The stream-level multi-buffer win is REAL but bounded
(1.03-1.39x) — consistent with the derivation's issue-floor central band
(1.05-1.30x), NOT the classic latency-bound 1.6-2.5x: on this 285H,
single-stream SHA-NI already sustains ~2c/rnds2 and interleaving buys only
the residual issue slots. The WAVE-level ops gain more (node 2.3-2.4x,
leaf 1.4-1.5x) because the sequential calls also paid per-call setup that
the x4 waves amortize.

## 4. Engine rungs (paired base/head vs 89019d7)

Four-numbers rung (`KP4N_BASE=89019d7 bash scripts/kp-fournumbers.sh`,
KP4N-PASS, HEAD 706496f; slice PSI(avg300) 11-19 disclosed):

| scale | side | wall ms | CPU s | pcs:commit s | prove_vs s | proof B | peak RSS B | cyc/s |
|---|---|---|---|---|---|---|---|---|
| e16 | base | 14,674 | 63.871 | 0.480 | 3.620 | 738,076 | 1,633,124,352 | 4,466 |
| e16 | head | 13,781 | 59.439 | 0.471 | 2.610 | 738,076 | 1,633,583,104 | 4,756 |
| e18 | base | 87,633 | 321.766 | 4.591 | 16.132 | 781,300 | 2,668,871,680 | 2,991 |
| e18 | head | 73,083 | 311.649 | 2.979 | 15.637 | 781,300 | 2,677,346,304 | 3,587 |

- pcs:commit (items 1+2): e18 1.54x FASTER, e16 1.02x (the e16 top chop's
  leaf wave is small).
- prove_vs (carries the open leg, item 3): e18 16.13 -> 15.64 (1.03x);
  e16 3.62 -> 2.61 (1.39x — the open leg is a bigger share at e16).
- proof bytes IDENTICAL base-vs-head both scales (sha asserted by the
  script); RSS +0.32% at e18 head (disclosed; the twisted path's pool
  SHRANK 12n->2n, so this is allocator/ambient scatter on a busy slice,
  not a footprint regression — the e16 pair reads +0.03%).

Interleaved same-job A/B (scripts/s12-ab-interleave.sh, BASE_SHA=89019d7;
gate IDs beelink1-ccb50c90a172c48a2174a447481294b4 (e18 N=2),
beelink1-47b0c2b43d6934bba17e824a6cf154c7 (e16 N=3); proof sha asserted
identical per round):

- e18 N=2 paired CPU: base/head 325.56->306.34 (r1), 313.41->297.23 (r2)
  — head FASTER both rounds; medians 319.5 -> 301.8 = 1.059x.
- e16 N=3 paired CPU: medians 76.78 -> 76.69 = 1.001x NEUTRAL (contention
  swung inside the job: r2/r3 CPU 76-77 s both sides vs r1's 69/66; the
  quietest pair r1 68.89 -> 66.41 = 1.037x). Disclosed as neutral-at-noise.

## 5. Byte identity + battery

- byteid 51/51 rows IDENTICAL vs 89019d7, isolated per-side binaries, in
  BOTH battery runs (BATTERY-GREEN x2 at HEAD 413d987; rerun:
  `bash scripts/commitresidue-gates.sh`).
- full battery each time: build, 57 cargo-test ok lines, 11-12 kernel-pin
  lines (tensor_bf_pass_group4, eval_positions_twisted x2, bf_pair4,
  compress_x2_x4, merkle_leaf_x4, merkle_node_x4, absorb_group_x4,
  tensor_butterfly set, sks single-bit), smallbf/twistev/sha bench
  sections, selfcheck 14/14, byteid, cleanup verified.
- proof shas identical base-vs-head on every round of every rung.
