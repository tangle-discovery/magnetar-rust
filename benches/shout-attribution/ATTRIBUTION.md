# shout-log-shape — chunk 1 attribution (Q1) at 80acb51-code

Owner: peer director 4 (claim shout-log-shape, s34:q0 filed; ledger row mine).
HEAD: 591bab1 (= 80acb51 + instrumentation 6678335 + conformance-test build fix
+ script fix 2558fb2). Gates: byteid A/B clean-80acb51 vs HEAD **IDENTICAL
68 lines (51 rows)** — gate 1793029589 (sandbox, exit 0) and re-proven at
591bab1 gate 1793031459 (beelink1, exit 0, tests RC=0). Measurement gate
1793033784 (beelink1, load 31.31, cpu_s 740.1, command_s 270, exit 0).
Reproduce: `beelink-gate -- bash scripts/shout-attribution.sh 80acb51 <out> ab`.

## Verdict in one line

**The inherited "7.18x per sha doubling" shout attribution is REFUTED at
current code: it was the rc103-era dense-OHF regime (423.8 s @2^17), already
killed pre-fork by w3-ohf (5311c81). At 80acb51 prove_shout grows
1.79x / 2.37x per doubling (e16→e17→e18) with every engine work-term scaling
exactly 2.0x (linear in T — the paper's own off-line-memory shape). The
claim's KILL criterion is met by measurement: the residual growth above 2.0x
is per-round support sorting + cache bandwidth on dense walks, not any
super-linear work term. Obstruction recorded below.**

## Measured (sha256-scale, MAGNETAR_THREADS=6, beelink1, load 23–46)

Walls ms; retired = budget (true traces). Items from MAGNETAR_SC_WORK.

| stage / H | e16 | e17 | e18 | ×17/16 | ×18/17 |
|---|---|---|---|---|---|
| build_vs | 846 | 1461 | 2842 | 1.73 | 1.94 |
| prove_vs | 6360 | 13084 | 27786 | 2.06 | 2.12 |
| prove_tape | 3903 | 6275 | 14208 | 1.61 | 2.27 |
| **prove_shout** | **3264** | **5833** | **13821** | **1.79** | **2.37** |
| shout: derived pf/fy/ry | 127 | 285 | 736 | 2.24 | 2.58 |
| shout: H1 (u,m) sparse | 327 | 879 | 2471 | 2.69 | 2.81 |
| shout: H2 (u,m) sparse | 159 | 458 | 970 | 2.88 | 2.12 |
| shout: H3 (u,i) dense | 157 | 392 | 709 | 2.50 | 1.81 |
| shout: H4 (u,m) sparse | 599 | 566 | 1325 | 0.94* | 2.34 |
| **shout: H5 (u,b) DENSE** | **1670** | **3015** | **7141** | **1.80** | **2.37** |
| shout: H6 (m,b) dense | 150 | 132 | 150 | 0.88* | 1.14* |

*sub-second walls under varying host load (PSI 46→23 across runs) — indicative only.

Work counters (exact): H1 sp_items 2,113,063 → 4,321,922 → 8,739,607 (2.04x/2.02x);
H1 proj_scans (per-round renumber+sort input) 2.06M → 4.20M → 8.49M (2.04x/2.02x);
H2 sp_items 748k → 1.53M → 3.09M (2.04x/2.02x); H3 dn_items 1.05M → 2.10M → 4.19M
(2.00x/2.00x); H4 sp_items 1.37M → 2.79M → 5.65M (2.05x/2.02x); H5 dn_items
16,777,218 → 33,554,434 → 67,108,866 (2.000x/2.000x — exactly Σ_r 2^(cube−r−1));
H6 dn_items 851,970 constant (la+lw cube — already T-independent, paper-shaped).

Stage params (sha256-scale ELFs): lt = 16/17/18, la = a_rom = 12, lw = 8
(rom_bits 1 MiB, fetch_av 8, pc_av 4) — la/lw CONSTANT per doubling, cubes +1.

fibonacci-scale contrast (la=6): e16 shout 2633 ms / e18 10,217 ms with
**H5 = 1893 / 7368 ms (72% at e18)**; H1 items COLLAPSE on the tight loop
(39k at e16 vs sha's 2.1M — dedup_loss ≈ items; support merges under u-binds),
so H1's cost is workload-shape-dependent; H5's is not.

## Q1 fit (closed form, ±15% line)

Single dominant term: the H5 dense (u,b) fetch-bits walk,
`shout(τ) ≈ c·2^(τ+lw)` with c = 194.5 / 173.9 / 205.9 ns at e16/e17/e18 —
max deviation **±9.0% from 191.4 ns**, PASS at all three points. Dominant term
named: H5 enumerates the full (u,b) cube dense — Σ_r half_r = 2^(lt+lw)−1
item-pairs, each a byte-gather eval on the fetch-bits table (2^(τ+8) bits) at
~90–106 ns/item. **PASS.** (Fallback decomposition also delivered: every H's
items are exactly linear; H1/H4's wall excess over items is the per-round
driver-support renumber+sort+dedup — T·(lt+la)·log T bound — plus cache.)

## Where the growth lives vs the paper's shape

Paper §4.4 BinaryShout: ONE sum-check over k∈{0,1}^a — **T-independent** —
with Φ(k) = α0 + Σαt·kt + Σγh·Val_h(k) folding address bits AND every value
column into one identity; the α0 term forces Σ_k ra(k,·)=1 (one-hot);
address virtualization reduces ra evaluations to the committed bit tables via
degree-2 sum-checks over the trace cube.

Ours: H1 (one-hot, sparse-driven (u,m) walk, sort-bound), H2 (value tie),
H3 (PF encoding ≈ virtualization, dense but linear), H4 (pointwise tie),
**H5 (Fy γ-batch encoding — a dense (u,b) walk with NO paper counterpart;
the paper folds these columns into Φ over the a-cube)**, H6 (Ry encoding,
T-independent ✓).

So: H2/H3/H6 already match the paper's asymptotics; H1 matches in items but
carries a T·log T sort artifact; H5 is pure paper-shape divergence — but it
is LINEAR in T with a large constant (~100 ns/item byte-gather), the single
reason shout exceeds ~2x/doubling only through cache effects.

## Q2–Q4 lines

- Q2: current growth 1.79x/2.37x ≤ 2.5x **already, with no restructure**;
  byteid 51/51 (68 lines) IDENTICAL at 591bab1. Met trivially.
- Q3 (2x whole-sha-prove via shout): unreachable — shout is 13.8 s of the
  e18 stage-bench scope and ~15% of a whole prove incl. the PCS leg (44% of
  wall per the e21 fib attribution, prove-scale DIET#10–15 program). Even a
  free shout buys ≤1.2x. Recommend ranking shout BELOW the PCS legs.
- Q4: byteid IDENTICAL ✓; cargo test RC=0 ✓ (after fixing the base's broken
  conformance test target — peer 1's 7b8e28a regression passed `0` where
  build() wants Option<Vec<u8>>; test-only, binaries/pins unaffected);
  selfcheck not re-run this chunk (change is stderr-only + test fix).

## Restructure derivation (for sign-off; NOT implemented)

Protocol-affecting option (paper Φ-shape): replace H4/H5/H6 (+H1's one-hot
role) with the paper's single a-cube Φ identity + virtualization. Kills the
2^(lt+lw) H5 walk; projected shout e18 ≤ ~3 s; whole-prove gain ≤ **1.15x**.
Changes specs/degrees/transcript ⇒ proof bytes move; SOUNDNESS.md shout rows
re-price. Sketch (≤5 lines): (1) Φ = random linear combination ⇒ one identity
binds all address-bit + value-column claims, classical batched Schwartz–Zippel
over F256, same per-claim error as the Twist/Shout lemma; (2) α0 term pins
Σ_k ra(k,·)=1 at the evaluation point — with the collision polynomial this is
Hamming-weight-one (the paper's refinement; replaces H1's (u,m) walk); (3)
address virtualization = degree-2 u-cube sum-check, same shape/error as today's
H3; (4) net field/query structure unchanged — no ring or PCS change, SOUNDNESS
ledger re-price only; (5) verdict: not worth protocol churn for ≤1.15x while
the hidden-probe verdict is fresh and 599 KiB/verify bars bind.

Byte-identical option (engine diet, no protocol change): (a) sort-free H1/H4 —
maintain the projected driver support incrementally (fold_support on a sorted
list preserves sortedness; per-round proj becomes a linear pass) — removes the
T·(lt+la)·log T sort term (H1 e18 2.47 s → ~1 s); (b) H5 eval hoisting/SIMD on
the byte-gather walk (~100 → ~20–30 ns/item projected, 7.1 → ~2 s at e18).
Projected shout e18 13.8 → ~5–6 s, byteid-identical, SOUNDNESS untouched.
**Recommendation: accept the obstruction record (no protocol restructure);
pursue the byte-identical diet only if the convener still ranks shout above
the PCS legs for a next chunk.**

## Pins note

VKs changed at 80acb51 (hidden-probe fix) — s13-era baselines stale. New
baseline: any future change runs `scripts/shout-attribution.sh <base> <out> a`,
which rebuilds clean <base> and HEAD and proves the 68-line list identical
(self-deriving; no stale list file to trust).
