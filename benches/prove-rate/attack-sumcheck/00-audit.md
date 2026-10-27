# attack-sumcheck baseline audit — source-derived ops/row counts (step 1)

Owner: s7 attack-sumcheck. Companion measurement script: `scripts/sumcheck-baseline.sh`
(run through beelink-gate at committed HEAD; distilled rows land in `01-baseline.md`).

Scope per the escalation: the SUM-CHECK ENGINE — `crates/msumcheck` and its two
biggest callers, `pcs:batch` (MosaicPCS batch sum-check, `mpcs::mosaic`) and
`vs:outer` (Virtual Spartan outer, `mspartan::{virtual,sparse_outer,zbits}`).
The `vs:minner` tail of `prove_vs` runs the generic products engine and is
included where it matters.

Field-op costs (measured by attack-commit's baseline at gate 1792921716):
K-mul 5.27 ns single-thread (189.6 Mmul/s; PCLMULQDQ present, VPCLMULQDQ idle);
`F256::mul` = 3 K-muls + single-bit MU fold + 2 XORs (tower256.rs:110) ~= 3 K-muls;
`F256::add` = 4 u128 XORs; `mul_small(t<8)` = <=2 shift-fold chains, no CLMUL.

## A. pcs:batch — `mpcs::mosaic::blockwise_batch` (mosaic.rs:468)

Round classes over the l rounds (l = log2 |G| = log2 T + 14 at the fib shapes;
k_mat = max(2, l-25) caps bound-G tabs at 2^25 entries):

| class | rounds | per-pair work (source) | F256 muls/pair |
|---|---|---|---|
| k=0 bits | 1 | 2 `pbit` reads, 4 masked limb-XOR (mosaic.rs:678-688); factorized big points: 2 muls/h-block (690-728) | ~0 (small pts) / 2/2^t (big) |
| k=1 s/t | 1 | 4 `pbit`, `u = c0v.mul(e)` per pair (736-752); factorized: 4 muls/h-block (754-815) | 1 (small) / 4/2^t (big) |
| 2<=k<k_mat streaming | l-25-2 | 2^(k+1) `pbit` reads/pair, conditional adds into acc[p]; flush 2 muls per (p, h-block) (816-921) | 2^(k+1)/2^t amortized |
| k>=k_mat tab | ~25 | `a0.mul(e)`, `a1.mul(e)` per pair + 2 flush muls/h-block (922-975); 6 scaling muls per WORK ITEM (~2^19 pairs) (990-997) | 2 (+2/2^t) |

Per-ROUND fixed costs: `EqFac::new` per claim (~2^(m/2) muls, m = li-k-1), eqk
table (streaming rounds), `subs` build+sort, `rscal`/ext updates — all O(claims)
or O(sqrt(npairs)), NOT per row. Per-pair allocation: NONE (raw u128 limb
accumulators). Per-round allocations: eqfac lo/hi + partials — O(claims + threads).

Row-level totals over the whole proof (per claim on component i): pairs walked
sum_k 2^(li-k-1) ~= 2^li, so **F256 muls ~= 2 * claim_weight** (claim_weight =
sum over claims of 2^li) at ~6 K-muls each, plus claim_weight bit reads at k=0/1.
Every claim of a component re-reads the SAME bound tab (2^(li-k) F256 entries,
32 B each) once per round from k_mat on.

Zero-support/sparse opportunity inside pcs:batch: NONE of the walks visit
zero-support rows by construction (h is claim-position-supported, G is dense
bits); the paper-parity verdict for this stage is VOLUME (byte-moving), so the
byte-identical levers here are (1) kernel constants (2 F256 muls/pair ->
VPCLMULQDQ), (2) the per-`pbit`-call streaming loops -> word-batched bit reads,
(3) tab locality across claims of one component.

## B. vs:outer — `mspartan::sparse_outer::SparseOuter` (lazy source)

Two engines (Rel::Bin, Rel::Fld) driven in lockstep from virtual.rs:192-212;
each runs its own `round_polynomial()` (own thread scope) per round, 20
instance rounds + 14 row rounds at the fib split (s=20, log_m=14 at e20).

Instance phase, level 0 (first round, all-bool matrices — the v2 layout is
all-bool): per (pair u2, union row r): 6 `lin_bit` walks = 2x(nnz_a[r]+nnz_b[r]
+nnz_c[r]) entry visits, each visit = tuple load + val test + `zbit_at` (1-2
loads + shifts + branch) + XOR (sparse_outer.rs:686-739); then 3 masked-XOR
F256 folds. **No field muls at level 0**; per-pair `pair_scaled_from_g` = 2
muls + 6 mul_small (117-125).

Instance phase, level L>=1: per pair: `accum` = 2 blocks x 2^L
`xor_row_into` (set-bit driven: ~1 word load + 4 u128 ops per set bit,
zbits.rs:263-283); per union row: 6 `lin_row_f` walks (per entry: F256 row
load + add [bool] or 2 K-muls) + 3 Karatsuba F256 muls + 3 eq-scale F256 muls
(sparse_outer.rs:804-884) => **6 F256 muls per (pair, row)** + walk traffic.
`suffix_f` (w_vars F256) rebuilt per round per engine (line 654).

Row phase (14 rounds): per pair: 7 F256 muls + ~8 mul_small (905-987) over
az/bz/cz + eqv tables; binds halve them in place (parallel, 1 F256 mul/entry).
Phase boundary: `matvec_f` (3 x m F256) + `folded_z` (q x popcount masked XORs,
parallel over word chunks, zbits.rs:334).

Allocation audit: per-thread ra/rb (2 x w_vars F256) per round (reused across
pairs — good); erho/eu/eqw/suffix_f per round per engine; NO per-pair heap
traffic on any hot path.

Fusion opportunity (byte-identical): the two engines share (a) the z bits and
eq weights (same rinst challenges for instance rounds, same W), (b) identical
`accum` row materialization — only tau (eu/erho) and the matrices differ; (c)
level-0 bit extraction per (row, u) currently re-walked per matrix per engine.
One fused pass over pairs computing both engines' partials halves the z-side
work and the level-0 entry traffic.

## C. vs:minner + m_batch (tail of prove_vs) — generic `msumcheck::SumcheckBuilder`

Round walk `accumulate_round_contribs` (lib.rs:298-344): per product per pair
(row): 2 F256 muls (p0,p1) + per extra t in 2..=deg: d mul_small + 1 F256 mul
=> deg=2 shape: **3 F256 muls/pair**. `bind_vec`: 1 F256 mul/pair. log_m
rounds. m_batch prep: 6 `eval_row_fold` tables + m x (5 adds + 1 F256 mul).

## D. Field kernel status on the PCLMULQDQ host

- `K::mul` (mfield/lib.rs:62): runtime-dispatched `mul_pclmul_native` (7
  PCLMULQDQs, all-XMM) — **no portable fallback on hot paths** (checked every
  mul through `clmul_available()` OnceLock; Beelinks report PCLMULQDQ+VPCLMULQDQ).
- `F256::mul`: 3 K-muls + `mul_pow_x(121)` single-bit fold — no fallback paths.
- VPCLMULQDQ (2-lane) is idle engine-wide; s6 attack-commit's K2 kernels it for
  the RS extend; adopting it for the sum-check walks (paired a0b0/a1b1 lanes)
  projects ~1.3-1.5x on mul-bound walks (7 -> ~5 clmul-equivalents per F256 mul).

## E. Lever list (pre-measurement ranking; re-rank after baseline walls)

1. [vs:outer] fuse the two lockstep engines' instance rounds (shared accum +
   shared level-0 walks, one parallel pass). Byte-identical (values don't mix).
2. [vs:outer] single-pass level-0: extract z bit once per (entry, pair) for
   both u0/u1 and all three matrices where column sets overlap.
3. [pcs:batch] word-batched bit reads for k=0/1/streaming walks (kill per-pair
   `pbit` call loops; 128 bits per load).
4. [both] VPCLMULQDQ F256 mul (coordinate with s6's K2; adopt where >1.3x).
5. [vs:outer] merge 3-matrix row walks into one sorted pass per row (1 load
   stream instead of 3 per matrix per pair).
6. [pcs:batch] tab locality: keep same-component claims' sub-chunks co-scheduled
   (already largest-first sorted; verify L3 hit rate via A/B at e18).

Numbers (walls, per-round splits, PBATCH geometry) land in `01-baseline.md`
from the gate run of `scripts/sumcheck-baseline.sh --points "16 18"`.
