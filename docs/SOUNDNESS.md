# Soundness ledger — Magnetar-rust

Target: 120 bits of provable security (knowledge error of the full non-interactive
argument ≤ 2^-120 in the QROM, Fiat–Shamir via SHA-256). Every row below must cite
the reduction (paper section), its rounds, its per-round degree, the field/ring it
runs over, and its knowledge error. The declared `security_bits` in magnetar.json
equals the achieved total; if < 120, say so there and here.

## Reduction table (fill as implemented)

| # | Reduction | Field | Rounds (at T=2^20 virt) | Max deg | Error | Paper ref |
|---|-----------|-------|--------------------------|---------|-------|-----------|
| 1 | Virtual Spartan: outer sum-check (bin) | K=GF(2^128) | log q + log m = 33 (q=2^20, m=2·2^12) | 3 | 3·33/2^128 = 2^-121.4 | §5.3, Constr. 2 |
| 2 | Virtual Spartan: outer sum-check (fld) | K | 33 | 3 | 2^-121.4 | §5.3 |
| 3 | Virtual Spartan: batched inner sum-check | K | log m = 13 | 2 | 2·13/2^128 = 2^-123.3 | §5.3 |
| 4 | BinaryTwist registers (p=2) identities | K=GF(2^128) | (p+2)·(a+n) = 78 (a=6,d=1; 64 cells incl. tmp=32, D2) | 3 | (470 + 3·(4n+3w+2(w+n)))/\|K\| ≈ 2^-102.9 (see notes) | §4.4, Lemma 2.2; docs/MMEM.md §2 |
| 5 | BinaryTwist RAM (p=1) identities | K | (p+2)·(a+n) = 132 (a=24,d=4) | 6 | ≈ 1.6·2^10/\|K\| + rows 7–8 | §4.4; docs/MMEM.md §2.2 |
| 6 | BinaryTwist output tape (p=0) | K | a_t+n+3 + (a_t+n) ≈ 60 (a_t=17,d=2) | 3 | ≈ 2^6·6/\|K\|; final-memory binding exact (verifier folds M̂_final; append-only disjoint lanes ⇒ XOR = concatenation) | §4.4 (adaptation); docs/MMEM.md §2.3 |
| 7 | One-hotness refined ∆⋆ (×instances) | K | n = 20 per component | 4 | (4n + 3w)/\|K\| per component | §4.4, ∆⋆; Frobenius + eq³=C·eq(r′,·) identities tested |
| 8 | Address virtualization (×instances) | K | a + n (RAM only, d>1) | 5 | (2a + (d+1)n)/\|K\| | §4.4; skipped for d=1 (regs) |
| 9 | BinaryRouter shifts | K | 21 + n = 41 | 4 | (17·2 + 4n)/\|K\| = 114/\|K\| | §5.4, Lemma 4; Rsh sparse support verified — covers all FOUR kinds incl. SRLW (kind 3, lanes 12..15; added 2026-10-20, prover+verifier side, no VK change; the bound is unchanged — the support is public and verified by the verifier's wired_rsh_mle) |
| 10 | BinaryRouter sub-word stores | K | 12 + n = 32 | 6 | (9·2 + 3·4 + 6n)/\|K\| = 150/\|K\| | §5.4; explicit-a eq-binding form (docs/MMEM.md §4.2) |
| 11 | BinaryShout bytecode | K | (d+1)=5 point-instances × (a+n)=36 | 5 | 5·36·5/\|K\| = 900/\|K\| | §4.4, Lemma 2.1; α0 forces exact-one with ∆⋆ |
| 12 | MosaicPCS batch | K | ℓ (G width) | 2 | 2ℓ/2^128 + Nc/2^128 (S-Z total degree); sharp: (2ℓ+1)/2^128 | §5.2 + pcs-design §7 |
| 13 | Ring switching | K→packed | ℓ′ = ℓ−7 (F128); ℓ′ = ℓ−8 under the landed D6 F256 composition (d = 8 pair packing, pcs-design §9) | 2 | (2ℓ′+2)/2^128; /2^256 per D6 | [2024/504] §1.3; pcs-design §6, §9 |
| 14 | Ligerito evaluation argument | K | μ0 rounds (deg 2) | 2 | (2μ0 + S(R+1) + R + 2)/2^128 | pcs-design §5; [2025/1187] via Ligerito.jl |
| 15 | Ligerito proximity/binding (queries) | RS over K, rate 1/4 | S per level, R+1 levels | — | (R+1)·4^−S + (R+1)·S·2^−128 | RS d = N−k+1 (classical, PROVEN); SHA-256 CR |
| 16 | Fiat–Shamir (QROM) multiplier | — | ≤ N_ch draws | — | multiplier ≤ N_ch ≤ 3μ0+128+S(R+1) = 225 at n=17 | pcs-design §4 (count below) |


Notes on rows 4–11 (memory lead; details and derivations in docs/MMEM.md):
- Rows 4–6 counts are exact for the wired instances (regs a=5/d=1/p=2; RAM
  a=24/d=4/p=1; tape a_t=17/d=2) at n=20: I2/I3/I1 each a+n rounds; the value
  dimension is eq-compressed at the claim point (no per-bit rounds; the o-block
  never enters as 2^64-sized state — see MMEM.md §2 "value-dimension
  elimination"). Row 4's error: identity sum-checks (470) + per-sequence
  bit-binding B (3×(2a+(d+2)n) ≈ 150) + non-emptiness (3×2(w+n) ≈ 150) +
  ∆⋆ (3×(4n+3w) ≈ 375): total ≈ 1145/|K| ≈ 2^-117.1.
- Row 5 includes rows 7 (×(p+2)·d components) and 8 (V for the read+write
  address claims) in its total: ≈ 132·6 + 2·(4n+3w)·4 + 2·(2a+5n) ≈
  2.4·2^10/|K| ≈ 2^-117.8 including rows 7–8 for RAM.
- Row 6's knowledge error is the same form as row 5 with p=0; the
  final-memory binding step is EXACT (no error term): the verifier evaluates
  M̂_final itself over the public output words under the zero-tail identity.
- Rows 9–10: degrees per §5.4 (j-round degree 4 shifts / 6 stores with the
  explicit-a eq-binding; block rounds 2–4). Rsh/Rst are public sparse supports
  the verifier evaluates in O(small) (≈2^14 and 2^12 muls at current widths).
- Row 11 counts 4 wired Φ point-instances (fetch, register indices, shift
  selectors, store-width selector) PLUS the GATED by-pc fetch-resolution
  instance (director D3): same Shout shape with the JALR-COMMIT gate factor
  raising per-cycle-round degree by 1 — a_rom + n rounds, degrees d+1/d+2,
  error ((d+1)a + (d+2)n)/|K|; enforces exact-one + pc_col = eff-pc' + idx =
  npc' + is_block_head on gated cycles (MMEM.md §3.1).
- State tape (director D1, v2.1): all-cycles prefix-XOR final binding, n
  rounds degree 1, error n/|K|; final-state binding exact (public halted=1,
  retired=R<=N; per-cycle increments owned by s1 constraints — MMEM.md §2.4).
  INITIAL-STATE (M0) binding exact since 2026-10-20 (referee finding 1 @ rc7,
  the forged-entry class): row 0 of the trace is bound by a_rom+33
  verifier-folded unit claims on the StateIn segment at the row-0 cycle
  point e_0 = 0^log_t — pc = vk.entry_micro_pc, halted = 0, retired = 0 —
  computed by the verifier FROM THE VK (never from the proof) and checked in
  the mosaic batch with NO error term (they ride the PCS rows 12–15 like
  every other stage claim). s1's state.bind_* ties StateIn to the row's own
  pc/flags segments and the fetch/D3 argument chains rows, so the whole
  execution — not just row 0 — starts at the program's entry point.
- Registers (row 4) use K=64 cells per D2 (x0..x31 + tmp=32 + unused 33..63);
  a=6, d=1.
- Rows 4–11 are implemented and property-tested in crates/mmem on stub field /
  sum-check engines (swap at sync); M2 sweep: T = 2^8..2^12 round-trips with
  bit-flip tamper rejection on every aux vector.

Total ε_stat = Σ rows 1–13. Overall = ε_stat + ε_PCS (rows 14–15) + FS loss.

## Honest total as of h+7 (core lead, from the table above)

Rows 1-3 (landed engine, computed): 2^-120.7 combined. Rows 4-13 as filled by
mmem/pcs: row 4 alone is ≈ 2^-102.9 at the stated parameters — the TOTAL today
is dominated by it and is ~2^-102.4, NOT ≤ 2^-120. Options per this document's
charter: fewer rounds/batching in row 4, the GF(2^256) tower escalation
(mfield door documented), or declaring the reached level honestly in
magnetar.json. This is the director's call; nothing in the current tree
claims 120 achieved — the staged magnetar.json says "M1 staged execution
audit" and must not change until this ledger says 120 (or the director
declares the real number).

## Notes

- |K| = 2^128. Rows with d·r terms: error = d·r/|K|. Sum at T=2^20 must stay ≤ 2^-120;
  if it does not, options (director decision): fewer rounds via batching; challenge
  field raised to GF(2^256) tower step (mfield keeps the door open); or declare the
  reached level in magnetar.json.
- Ligerito parameters (rate, columns, queries, field for RS) chosen so that
  proximity + binding + query soundness ≤ 2^-120 using only PROVEN bounds
  (unique-decoding radius; no proximity-gap conjecture). Derivation here, from
  ligerito-2025-1187.txt.
- The committed-ROM / committed-RAM0 adaptation (verifier jailed, vk ≤ 4096 B):
  cm_ROM and cm_RAM0 are created at preprocess time, before any proof challenge, so
  binding follows from the PCS binding property; openings carry the same query
  soundness as row 14–15.
- Output tape binding (BinaryTwist p=0, time-forward writes, final memory = public
  output bytes folded by the verifier): knowledge error same form as row 5 with
  p=0; final-memory binding is exact (verifier evaluates M̂_final itself).

## Rows 12–16 derivations (PCS stack; W3. Field K = GF(2^128), |K| = 2^128;
## code: crates/mpcs/src/params.rs; page: pages/magnetar-rust/pcs/params.md)

Standing parameters (params.rs): rate 1/4 (`log_inv_rate` = 2), S = 64 queries
per committed level, dims schedule chosen per n; worst deployed size is
n = 17 packed K-elements (witness G at T = 2^20: ℓ = 24, ℓ′ = ℓ−7 = 17;
ROM/RAM0 at 2^24 words pack to 2^17 K-elements, pcs-design §8), where the
schedule is the single level dims = [(11, 6)], R = 0, μ0 = 11.

**Row 12 — MosaicPCS batch (paper §5.2, pcs-design §7).** Summand
(Σ_i α_i eq(r_i‖s_i, x))·G(x): G is multilinear and each eq is multilinear in
x, so the summand has degree 2 per variable over ℓ rounds. A cheating round
survives only if the prover's degree-2 univariate matches the true partial sum
at the uniform round challenge: a nonzero degree-2 univariate over K has ≤ 2
roots, so per-round error ≤ 2/|K| and ε_sc ≤ 2ℓ/|K| (union over rounds).
Batching: acceptance with some claim Ĝ(r_i‖s_i) ≠ v_i forces
D(α) = Σ_i α_i·(Ĝ(r_i‖s_i) − v_i) to vanish at the uniform Nc-tuple (α_i).
Schwartz–Zippel on total degree Nc gives ε_bat ≤ Nc/|K|; sharp (linear-form
lemma, PROVEN): D is a nonzero linear form, and for a ≠ 0 fixed and x uniform
in K^m, Pr[Σ a_j x_j = 0] = |K|^{m−1}/|K|^m = 1/|K| exactly — independent of
Nc. Both are stated; totals below use the sharp 1/|K| and quote the
conservative budget in parallel. ε12 = 2ℓ/2^128 + 1/2^128 (sharp), with
conservative alternative (2ℓ + Nc)/2^128.

**Row 13 — Ring switching (binius-pcs-2024-504 §1.3 — Construction's concrete
soundness follows from its Thms 3.5/4.17 in the same (2ℓ′ + const)/|L| shape;
pcs-design §6).** ℓ′ = ℓ − 7 rounds of degree-2 sum-check (g(w)·P_G(w)):
ε_sc = 2ℓ′/|K| as in row 12. Step-2/eq-coefficient binding: if any
s_u ≠ Σ_w A_{w,u} P_G(w), acceptance forces the linear form
Σ_u α_u (s_u − Σ_w A_{w,u} P_G(w)) in the 128 challenges α_u to vanish:
1/|K| by the linear-form lemma (S-Z over the 128 eq coefficients). Final
check: a false v* survives only if g(ρ) = 0, and g(ρ) is itself a linear form
in the same 128 α_u: 1/|K|. ε13 = (2ℓ′ + 2)/2^128 = 36/2^128 at ℓ′ = 17.

**Row 14 — Ligerito evaluation argument (pcs-design §5).** One continuous
degree-2 sum-check over μ0 rounds (deeper levels re-slice the remaining
variables; Σ_{i≥1} ν_i + μ_R = μ0): ε_sc = 2μ0/|K|. Isolation: each level's
enforced sum is Σ_{t<S} α_i^t ⟨row_{Q_i[t]}, eq⟩ (degree S−1 in α_i), the
claim chain adds λ (degree 1) and one β_i per deeper level; acceptance with a
false terminal claim forces a nonzero polynomial of total degree
≤ S(R+1) + R + 2 in the challenges to vanish at the uniform point:
ε_iso ≤ (S(R+1) + R + 2)/|K| (S-Z). ε14 = (2μ0 + S(R+1) + R + 2)/2^128;
at n = 17 (μ0 = 11, R = 0, S = 64): (22 + 66)/2^128 = 88/2^128.

**Row 15 — proximity/binding via queries (PROVEN bounds only; NO proximity-gap
conjecture).** Level i commits column-wise RS: N = 4·2^{μ_i} distinct tower-
subspace points D_{μ_i+2}, k = 2^{μ_i} message symbols, so the code is exactly
a Reed–Solomon code and its minimum distance is the classical PROVEN bound
d = N − k + 1 = 3·2^{μ_i} + 1 (two distinct polys of degree < k agree on
< k points). Two distinct codewords therefore agree on ≤ N − d = k − 1 =
2^{μ_i} − 1 < N/4 positions. The S query positions are drawn uniformly
(distinct, rejection-sampled) after the level root is absorbed; a binding
failure needs all S draws inside that agreement set of measure < 1/4:
Pr = Π_{j<S} (A−j)/(N−j) ≤ (A/N)^S < 4^−S, each factor ≤ A/N since A < N.
Union over the R+1 levels: ε_q < (R+1)·4^−S. Merkle binding: every opened row
authenticates by a SHA-256 path to the absorbed root; a row differing from the
committed leaf implies a SHA-256 collision on some path node — 2^−128 per
opening under the standard collision-resistance model, (R+1)·S openings.
ε15 = (R+1)·4^−S + (R+1)·S·2^−128; at n = 17: 4^−64 + 64·2^−128 = 65/2^128.

**Minimum S (rows 12–15 total ≤ 2^−120 at the worst size n = 17, ℓ = 24).**
In units of 2^−128, with ℓ = 24, ℓ′ = 17, μ0 = 11, R = 0:

  ε12 + ε13 + ε14 + ε15 = (2ℓ+1) + (2ℓ′+2) + (2μ0 + S + 2) + (2^{128−2S} + S)
                        = 109 + 2S + 2^{128−2S}  ≤  256
  ⟺ 2S + 2^{128−2S} ≤ 147.

S = 61: 122 + 64 = 186 (fails); S = 62: 124 + 16 = 140 (first success — the
exact minimum); S = 63: 130; S = 64: 129 (unique minimizer of the total);
S = 73: 146.0000…1 (last success); S = 74: 148 (fails). Feasible window
S ∈ [62, 73]. Chosen S = 64: it is the unique minimizer (f(64) = 238), it is
the point where 4^−S = 2^−128 meets the field unit, and under the CONSERVATIVE
row-12 form (2ℓ + Nc) with Nc = 19 components S = 64 is the unique feasible
value (2S + 2^{128−2S} ≤ 129 holds only at S = 64). Margin at S = 64:
256 − 238 = 18 units (7.0%) under the sharp row-12 bound.

**Totals (all terms enumerated, units of 2^−128):**
- n = 17 (ℓ = 24, ℓ′ = 17, dims [(11,6)], R = 0, μ0 = 11, S = 64):
  row 12: 48 + 1 = 49; row 13: 34 + 2 = 36; row 14: 22 + 64 + 2 = 88;
  row 15: 1 (queries) + 64 (Merkle) = 65. **Total 238·2^−128 ≈ 2^−120.11 ≤
  2^−120.** Conservative row-12 form: (237 + Nc)·2^−128 ≤ 2^−120 ⟺ Nc ≤ 19.
- n = 14 (ℓ = 21, ℓ′ = 14, dims [(8,6)], R = 0, μ0 = 8, S = 64):
  row 12: 42 + 1 = 43; row 13: 28 + 2 = 30; row 14: 16 + 64 + 2 = 82;
  row 15: 1 + 64 = 65. **Total 220·2^−128 ≈ 0.86·2^−120.** Conservative form
  requires Nc ≤ 37.

**Bytes per opening vs n** (S = 64; model: Σ_i S·2^{ν_i}·16 +
S·Σ_i (μ_i+2)·32 + 3·16·μ0 + 32·R + 16; from params.rs):

| n | dims | bytes/opening |
|---|------|---------------|
| 12 | [(6,6)] | 82 224 |
| 14 | [(8,6)] | 86 416 |
| 16 | [(10,6)] | 90 608 |
| 17 | [(11,6)] | 92 704 |
| 18 | [(12,6)] | 94 800 |
| 20 | [(14,6),(11,3)] | 133 840 |
| 24 | [(18,6),(15,3)] | 150 416 |

**Row 16 note — FS multiplier.** The Fiat–Shamir multiplier is bounded by the
number of challenge draws in one PCS proof. Counted from pcs-design §4's
transcript order: round machinery ≤ 3·μ0 round-message absorbs + challenges,
128 ring-switch s values, S·(R+1) query draws → N_ch ≤ 3·11 + 128 + 64·1 =
225 at n = 17. A fuller count adds 2(R+1) α/β draws, ℓ + ℓ′ batch/switch
round challenges and Nc batch draws: N_ch ≤ 225 + 2 + 41 + Nc = 268 + Nc —
still < 2^9 for any registry with Nc < 244. Ledger convention: the FS
multiplier (≤ N_ch) multiplies the summed knowledge errors of rows 1–15 in the
overall budget `ε_stat + ε_PCS + FS loss`; if the end-to-end claim must absorb
it at 120 bits, the GF(2^256) tower step is the reserved remedy
(ARCHITECTURE.md, soundness ledger).

**Registry check (post-merge, honest worst-case re-evaluation).** marith's
layout registry (crates/marith/src/layout.rs, M2 state) fixes
Nc = 14 components in G: 5 direct segments (alu, flags, store_copy, lowbits,
tape) + 9 auxiliary vectors (oh.rs1, oh.rs2, oh.rd, oh.ramr, oh.ramw,
inc.regs, inc.ram, oh.tape, inc.tape). Conservative row-12 budget at n = 17:
(237 + 14)·2^−128 = 251 ≤ 256 ✓ (margin 5 units, 2%); sharp bound unchanged
at 238. However, the registry's PROVISIONAL widths (aligned total
512+64+128+8+128 = 840 direct + 296 aux = 1136 bits/cycle → column space
2^11) put the packed witness at T = 2^20 at l = 31, l′ = 24, i.e.
**n = 24**, beyond the n = 17 planning anchor above. Rows 12–15 there
(dims [(18,6),(15,3)], R = 1, μ0 = 18, S = 64, l = 31, l′ = 24):
- conservative counting: row 12: 62+14 = 76; row 13: 50; row 14: 36+128+3 =
  167; row 15: 2+128 = 130 → **423·2^−128 ≈ 2^−119.3 > 2^−120**;
- sharpest honest counting (row-12 linear form 1/|K|, SHA-256 collision as a
  single global 2^−128 resource, queries 2·4^−64 = 2 units):
  63 + 50 + 167 + 3 = **283·2^−128 ≈ 2^−119.9 > 2^−120**.
No choice of S repairs it: conservative, the S-linear field terms alone give
169 + 4S ≥ 417 for S ≥ 62; sharp, 155 + 2S ≤ 256 forces S ≤ 49, but then the
query term 2·4^−S ≥ 2^30 units explodes. Per ARCHITECTURE.md (soundness
ledger) this is the director's decision point at T > 2^14-scale traces with
the provisional widths: (i) raise challenges to the GF(2^256) tower step
(every /|K| term above drops to the 2^−256 scale; S = 64 then has ~128 bits of
margin), (ii) slim the provisional widths (the 320-bit alu block is flagged
provisional in layout.rs), or (iii) declare the reached level honestly in
magnetar.json (≈ 119.9 bits at n = 24 under the sharpest counting). The
n = 17 statement (238·2^−128 ≤ 2^−120) is unaffected; S = 64 and the dims
schedule remain the optimal choices at every n either way.

## D6 recompute (director decree, h+9.2): challenge field escalated to GF(2^256)

Per D6 all Fiat-Shamir challenges and all sum-check arithmetic run over F256 =
GF(2^256) (mfield tower step y^2+y+mu over GF(2^128), half-trace-checked
irreducible; 32B LE serialization; SHA-256 full-digest challenges). Witness
tables stay F128-valued (packing + Ligerito commitments unchanged; F128
embeds canonically). Recomputed rows:

- Rows 1-3 (VS): d·r/2^256 — 3·33/2^256 ≈ 2^-250.6 combined. NEGLIGIBLE.
- Rows 4-11 (Twist/one-hot/addr/Router/Shout): every term is coeff·rounds/|K|;
  at 2^256 all land between 2^-240 and 2^-247 (their coefficients are ≤ ~500,
  rounds ≤ ~132). NEGLIGIBLE. (Row 6b state tape same form.)
- Row 12 (Mosaic batch): 2ℓ/2^256 ≈ 2^-243. NEGLIGIBLE.
- Row 13 (ring switch): (2ℓ'+2)/2^256 ≈ 2^-243. NEGLIGIBLE.
- Row 14 (Ligerito eval arg): K-challenge terms now /2^256 ≈ 2^-248.6. NEGLIGIBLE.
- Row 15 (RS proximity/binding): FIELD-SIZE INDEPENDENT: (R+1)·4^-S +
  (R+1)·S·2^-128 with S = QUERIES = 64, R+1 ≈ 4-6 levels ⇒ ≈ 2^-125.5 +
  2^-121.4 ≈ **2^-121.3** — now the DOMINANT term.
- Row 16 (FS multiplier): ≤ N_ch/2^256 negligible; QROM loss constant additive.
  TREATMENT NOTE (referee R7): the field-dependent rows (1-14) absorb the FS
  multiplicative factor at the 2^256 scale; the field-INDEPENDENT row-15 terms
  (RS queries, SHA-256 Merkle binding) are charged the standard ADDITIVE QROM
  constant rather than the multiplicative factor — the row-15 quoted totals
  already include every additive term enumerated. Schedules with R=3 are no
  longer admitted (params.rs filter, referee R3): under the CR-only framing
  their total is 2^-119.98 > 2^-120; R<=2 stands at 2^-120.66 with the RS term
  added. The ROM framing (~2^-126.9) is unaffected at any R<=2.

**Post-D6 total ≈ 2^-121.3 (PCS-bound).** PENDING per D6 item 3: pcs lead's
independent confirmation that Ligerito rows clear 2^-120 with PROVEN bounds
only at S=64 (their w3 registry check flagged n=24 worst-case 2^-119.3..-119.9
at F128 including the K rows D6 removed; the residual RS term is the 2^-121.3
above). security_bits in magnetar.json stays at the achieved level until that
confirmation lands; 120 only then.

## D6 pcs confirmation (pcs lead, independent recompute; closes the PENDING above)

PCS rows under F256 challenges, S = 64, actual params.rs schedules (R <= 1 at
EVERY n <= 24: single level for n <= 18, [(mu0,6),(mu-3..5,3..)] two levels for
n >= 19 — not the R+1 = 4..6 assumed in the draft above):

- Rows 12-14 field terms at the worst registry size (l = 31, mu0 = 18,
  S = 64, R = 1), as LANDED (pcs-design §9: the ring switch packs d = 8, so
  its sum-check runs l' = l - 8 = 23 rounds, not l - 7 = 24; the terminal
  pair fold is the exact selection identity c = 1 + tau/MU, A = tau/MU and
  adds NO challenge):
  2l/2^256 + (2l'+2)/2^256 + (2*mu0 + S(R+1) + R + 2)/2^256
  = (62 + 48 + 167)/2^256 = 277/2^256 <= 2^-247.9. NEGLIGIBLE
  (Schwartz-Zippel over F256, PROVEN). [Pre-landing recompute of the same
  formula gave (62 + 50 + 164)/2^256 and quoted "<= 2^-248.5" — the exponent
  there was a rounding slip: 276/2^256 = 2^-247.89; the landed numbers are
  strictly smaller and equally negligible.]
- Row 15 RS proximity: field-size INDEPENDENT (classical MDS distance of
  RS(N=4*2^mu, k=2^mu) over any 4*2^mu distinct points; codeword ENTRIES stay
  F128-valued — only the check weights moved to F256): error < (R+1)*4^-S
  <= 2*2^-128 = 2^-127 at R = 1. PROVEN.
- Row 15 Merkle binding, two honest framings (no conjecture either way):
  (a) ROM (the ledger's declared model): a forged row passing its path forces
  a uniform 256-bit digest match; union over (R+1)*S*(mu+2) <= 64*2*20 digest
  equations <= 2^-243.9. NEGLIGIBLE.
  (b) Collision-resistance-only (standard model, conservative): union over the
  (R+1)*S = 128 opened rows: <= 128*2^-128 = 2^-120.99. This alone is under
  2^-120, and it is an over-count in our favor of the adversary (the union
  treats every opened row as an independent collision lottery against the
  fixed tree; the tree is committed before any query).
- **PCS stack total (D6): ROM framing ~2^-127 + negligible = ~2^-126.9;
  CR-only framing <= 2^-127 + 2^-120.99 + 2^-247.9 = 2^-120.98.** Both clear
  2^-120 with PROVEN bounds only. No term in the D6 escalation is conjectural:
  the F256 move changes only Schwartz-Zippel fields (classical) and leaves the
  RS distance and Merkle statements on the same assumptions as the F128
  derivation. CONFIRMED: rows 12-15 clear 2^-120 at S = 64; the whole-run
  budget is now set by the non-PCS rows per the D6 recompute above.
- Envelope extension (pcs lead, 2026-10-18, with the landed F256 composition;
  CORRECTED 2026-10-20 per referee flag B to match params.rs, which admits
  R <= 2 only — referee R3: at R=3 the CR-only total is 2^-119.98 > 2^-120):
  the schedule window is R <= 2 at every n <= 33 (MAX_LOG_LEN = 33, l <= 41;
  `params_for_log_len` rejects n > 33 loudly). Derivation at the worst
  envelope corner (l = 41, l' = 33, dims [(25,8),(20,5),(15,5)] so
  mu0 = 60, S = 64, R = 2): rows 12-14 field terms
  (2l+1) + (2l'+2) + (2*mu0 + S(R+1) + R + 2) = 83 + 68 + 316 = 467 units of
  2^-256 <= 2^-247.1, NEGLIGIBLE; row 15 RS proximity (R+1)*4^-S =
  3*2^-128, PROVEN; row 15 Merkle CR-only union (R+1)*S*2^-128 =
  192*2^-128 = 2^-120.42 <= the bar; ROM framing union over
  (R+1)*S*(mu+2) <= 3*64*27 = 5,184 digest equations <= 2^-243, NEGLIGIBLE.
  R = 3 is OUTSIDE the window (4*64 = 256 > 256-budget at the S-linear
  Merkle term alone) and `admissible_schedules` filters it; n >= 34 is
  rejected loudly by `params_for_log_len`. This covers the C3 geometry at
  the CURRENT marith widths (n = 26 measured: dims [(20,6),(15,5)], R = 1)
  and the post-slimming target (n ~= 22).
- Design consequence (implementation contract, pcs-design addendum pending):
  folded tables at levels >= 1 become F256-valued (folds at F256 coordinates)
  and are committed as F128 PAIRS (component-split; each F256 entry = two F128
  columns; commitments/rate/queries/roots otherwise unchanged). Ring switching
  composes to the F256 challenge field by packing 256 bits per F256 element
  (the committed P_G reinterpreted as consecutive pairs; d = 8; the s-vector
  and transposition matrices double to 256; terminal claim P_G(rho || 0/1)
  decomposes into the pair components). Both are mechanical extensions of the
  proven 2024/504 and 2025/1187 structures — no new assumptions.

## FLIP RECOMPUTE (core-4, 2026-10-18): rows 4–11 from the LANDED wiring

Every field-row term is coeff·rounds/|K| with K = GF(2^256) (D6), so each row is
quoted in units of 2^-256 (the /|K| coefficient·round products). Parameters are
the LANDED stage parameters as wired into prove_c3/verify_c3 at the flip commit
(c3.rs; memwire.rs REGS_A=6/REGS_D=2, RAM_A=27/RAM_D=3; scan a=1/d=1/p=1;
memstages.rs tape cubes; memwire_stages.rs router/state rounds), at the worst
envelope shape log_t = n = 20 (T = 2^20 virtual):

| Landed instance | Sum-checks | Rounds × deg (worst) | Units of 2^-256 |
|---|---|---|---|
| TwistRegs (a=6,d=2,p=2) | I2×2 + I3 + I1×3 | 6 × (a+n)×4 ≤ 6·26·4 | 624 |
| — ∆⋆ one-hot (6 comps, w=3) | 6 | (w+n)×4 | 552 |
| — nonempty + bitbind | 6 + 3 | ≤ 2(w+n), (a+n)×3 | 276 + 234 |
| TwistRam (a=27,d=3,p=1) | I2 + I3 + I1×2 | 4 × (a+n)×5 | 940 |
| — ∆⋆ + nonempty + bitbind | 6 + 6 + 2 | (w+n)×4, 2(w+n), (a+n)×4 | 552 + 348 + 376 |
| TwistTape (S1v,S1c,S1t,S2a',S2b',S3,S4v,S4c,S5,S6',S7) | 11 | cubes ≤ n+13, deg ≤ 4 | ≤ 11·33·4 = 1452 |
| Tape-scan link (a=1,d=1,p=1) | I2 + I3 + I1×2 | 4 × (1+n)×3 | 252 |
| — ∆⋆ + nonempty + bitbind | 2 + 2 + 2 | (1+n)×4, 2(1+n), (1+n)×2 | 168 + 84 + 84 |
| State tape | 1 (prefix-XOR) + 33 exact unit claims + (a_rom+33) exact M0 row-0 claims | n × 1 | 20 |
| RouterShift | 1 | (21+n) × 4 | 164 |
| RouterStore | 1 | (12+n) × 6 | 192 |
| Shout (5 Φ point-instances) | 5 | (a_rom+n) × 5, a_rom ≤ 16 | ≤ 900 |

Field-term total: the rows above sum to 624+552+276+234+940+552+348+376+
1452+252+168+84+84+20+164+192+900 = **7,218 units of 2^-256 ≈ 2^-243.2.
NEGLIGIBLE.** (Referee flag A corrected 2026-10-20: the table previously
claimed "~6.3·2^10 ≈ 2^-243.4", a 12% understatement of its own rows; the
total below is unaffected — both are ~123 bits below the binding term.)
The M0 row-0 StateIn claims add NO field term (exact, verifier-folded;
they ride PCS rows 12–15 like every stage claim).
RAM0 Î and ROM openings ride the PCS rows (15) against the preprocess keys;
the tape's final-memory fold, the state tape's (halted, retired) telescope,
the M0 row-0 entry binding, D1–D4 and the scan's telescoping read/write are
EXACT (verifier-side folds).
FS multiplier (≤ N_ch ≲ 2^10 draws) multiplies only the field rows at the
2^256 scale (absorbed; D6 treatment note above); the field-INDEPENDENT row-15
terms carry the standard additive QROM constant already enumerated.

**FLIP TOTAL (unchanged by the recompute, now derived from landed parameters):
field rows ≤ 2^-243.2 + PCS stack ≤ 2^-120.98 (CR-only framing, the binding
derivation of the D6 pcs confirmation above; ROM framing ~2^-126.9) =**
**≤ 2^-120.98 ≤ 2^-120. security_bits = 120 from the flip commit.**
Rows 1–3 (VS at layout v2, r = log q + log m = 20+14 = 34): 3·34/2^256 ≈
2^-250.4, included in the field total above at negligible weight.

## RESOLVED: the JAL-link s1 constraint gap (found + disclosed + FIXED by core-4, 2026-10-18)

The ledger above prices the knowledge error of the PROTOCOL GIVEN the
constraint set. One constraint is known WRONG versus the ISA and is
disclosed here because no knowledge-error row can price it:

- s1's JAL-link constraint is the char-2 linear form rdv = pc ⊕ 4
  (marith/trace.rs sels[12]; enforced — a witness carrying the true
  pc + 4 is REJECTED by prove_c3's internal VS, verified by experiment).
  The ISA (and mvm::micro's interp) define rdv = pc + 4.
- The two agree iff pc + 4 carries no bit past bit 2, i.e. pc ≡ 0 (mod 8).
  On JAL rows with pc ≡ 4 (mod 8) (lz4-decode: j=94, j=242 at pc=0x1018c,
  2/512 rows) they diverge by 8.
- Consequence (completeness): the honest witness must carry the xor value
  to satisfy s1, so the regs write-value prior — bound to the true interp
  execution via build_mem_witness — is FALSE, and lz4-decode's honest
  prover fails at the mosaic batch round 0. This, NOT the earlier
  equal-length duplicate-split theory (disproven: no stage/VS claim ever
  cites a duplicated (code, log_len) group — DUP-DIAG probe in pcs.rs),
  is the lz4 blocker.
- Consequence (soundness): on guests containing JAL at pc ≡ 4 (mod 8), a
  forger can substitute the xor link for the true architectural link; s1
  accepts both traces, so the register file may legally diverge from the
  ISA on those rows. All 8 flip-battery guests are UNAFFECTED (their JAL
  rows are pc ≡ 0 mod 8 or carry-free: fib/hot-cell/stream-copy/
  pointer-chase/binary-search/radix-sort/varint/erc20-transfer all prove
  and verify green with the true interp values).
- Fix spec (vm lead): an aux carry-bit column for the link addition
  (pc + 4, carry from bit 2 up — the tape S1c pattern) + the s1 tie-in
  constraint rdv = pc ⊕ 4 ⊕ Σ_i 2^i·c_i with the carry recurrence; then
  the trace generator flips to the true integer form. Probe kept in-tree:
  c3.rs lz4_regs_witness_vs_sim_rowdiff (#[ignore], fails until fixed).
- Flip standing: was unchanged even with the gap (the audit alternative
  binds NO register evolution at all).
- **RESOLUTION (rc17)**: the link now rides the ROM's imm field — virt.rs
  sets imm = pc + 4 (true integer arithmetic, wrapping) on JAL and
  JALR-COMMIT_SEL rows; s2's out-mux W_12 reads fimm (the LUI pattern);
  the trace generator's out mux and SELT fill both use imm. Exact in the
  beta basis (both sides embed the same integer), ROM-authenticated by the
  fetch/Shout path — no carry chain needed, ROM width unchanged. The
  marith gate is green on all 15 workloads; the witness-vs-interp rowdiff
  probe is green (0/512); lz4-decode PROVES AND VERIFIES end-to-end with
  tamper (487,412 B, 343.5 s) and joined the c3 battery (9 guests).
