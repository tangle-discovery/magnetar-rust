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
| 15 | Ligerito proximity/binding (queries) | RS over K, rate 1/8 | S per level, R+1 levels | — | L·((1+ρ)/2)^S + (opened digest equations)·2^−256 (ROM) | paper §6.1 unique-decoding radius (PROVEN); SHA-256 in the declared QROM |
| 16 | Fiat–Shamir (QROM) multiplier | — | ≤ N_ch draws | — | multiplier ≤ N_ch ≤ 3μ0+128+S(R+1) = 225 at n=17 | pcs-design §4 (count below) |


## Dated note — witness-diet DIET#1 (s13, 2026-10-26): select-equality rows, m and ℓ shrink

DIET#1 removed the five one-hot select-product witness families (OFFP 2048,
SELT 1024, LDSELPT 512, LDPT 448, TAPEP 64; 4,096 bits/row) from the
committed G. The R1CS reshapes them as select-equality rows
(sel·(x⊕anchor)=0 plus the (1⊕Σsel)·anchor=0 zero case); the s1/s2 matrices
change (machine_constraint_hash moves — vk moves by design), but the row
STRUCTURE of the ledger is unchanged and every geometry-dependent price
moves DOWN:

- Rows 1–3 (VS): m = 2·2^12 = 8,192 → 2·2^11 = 4,096 (z width halves,
  w_vars 8,192 → 4,096; q unchanged). Rounds 33 → 32 (outer), 13 → 12
  (inner); errors 3·33/2^128 → 3·32/2^128 and 2·13/2^128 → 2·12/2^128.
- Rows 12–13 (mosaic batch, ring switch): ℓ = log_t+14 → log_t+13 (e20:
  34 → 33); ℓ′ = ℓ−8 follows.
- Row 14: μ0 from params_for_log_len(ℓ−8) one step smaller; S, rate
  unchanged.
- Row 15: same S/rate unique-decoding bound; the derived N_LVL per proof
  recomputes from the smaller table (equal or fewer partial levels).
- Row 16: N_ch ≤ 3μ0+128+S(R+1) shrinks with μ0.
- Rows 4–11 (all memory arguments): UNTOUCHED — aux geometry, instance
  counts, rounds, degrees identical.

Same-language argument (why the reshape is not a new reduction): each
family's selector is one-hot-or-zero on the enforced domain (OPOH eq4,
LDSEL eq3, LDKOH eq3, OH32 eq5 + OFFLO gate, TAPEOH eq4 + emit3 gate,
SELS = products/lines of the Shout-bound one-hot class lanes and OPOH);
on that domain sel·(x⊕a)=0 ∧ (1⊕Σsel)·a=0 forces a = Σ sel·x exactly, and
off the domain the new form accepts a SUBSET (multi-hot selectors with
unequal sources become unsatisfiable). Committed values are unchanged
bit-for-bit on every surviving column (pinned by the marith gate suite);
only the four anchors' constraint plumbing changed.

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

## Dated note — witness-diet DIET#2 (s13-gen2, 2026-10-27): ROM pre-decode, the instruction one-hots leave the witness

DIET#2 moves the four instruction-derived one-hot decodes (OPOH/CONDOH/
SUBOH/LDKOH + their eq-decode trees, 120 witness bits/row) out of the
committed G and into the PUBLIC ROM row: the serialized row widens
178+2a → 214+2a with four pre-decoded one-hot fields (opoh 16 ungated
eq4; condoh 8 = class[BRANCH]·eq3; suboh 4 = class[JALR]·eq2; ldkoh 8 =
class[LOAD]·eq3 — exact functions of the serialized row bits, gated by
the row's own class lanes), Shout-authenticated against cm_rom. This is
the paper's own layout (§5.4 l.1564-1567). Content 7,064 → 6,944
bits/row-equiv; w_vars STAYS 4,096, ℓ STAYS log_t+13.

- Rows 1–3 (VS): m unchanged (w_vars unchanged); rounds/errors as before.
- Rows 12–14, 16: ℓ, μ0, S unchanged. Row 15 unchanged.
- Rows 4–11: UNTOUCHED except row 11 (BinaryShout): the authenticated
  table widens by 36 bits/row — SAME rounds (the (d+1)·(a+n) point
  instances and degree are width-independent), same error bound
  5·36·5/|K|; the ROM opening (row-15-adjacent digest equations) rides
  the same unique-decoding radius. Net: row 11 numerically IDENTICAL.
- Net R1CS rows: s1 −120 rows (the four tree families: 16·4 + 8·3 + 4·2
  + 8·3 = 120); s2 unchanged. No ledger row is driven by the row count.

Soundness direction: the moved bits were DETERMINED witnesses (each tree
node the C-side of its product row) whose values are pure functions of
PUBLIC ROM constants; they are now public BY CONSTRUCTION (the
preprocess table carries them; the verifier's own Shout instance
authenticates them). No accepting set changes on any surviving column —
this is not a new reduction, it is the REMOVAL of witness columns whose
values the ROM already determined publicly.

SCOPE NOTE (the fresh-call item): the standing DIET#1 ruling freezes the
vk beyond machine_constraint_hash. DIET#2 moves cm_rom (the committed
table widens) and cols_rom (178+2a → 214+2a) in the vk. Rows are all
FLAT/DOWN, but the LANDING needs a fresh root sign-off on those two vk
fields; this note documents the soundness content of that request.

## Dated note — witness-diet DIET#1b (s13-gen2, 2026-10-27): small product temps die, every ledger row FLAT

DIET#1b removes the seven small select-product witness blocks (T1/T2/D1
192, TAKP 8, RSELT 64, WDEL 32, WEFFP 3 = 299 bits/row; net −298 after the
+1 RSELG gate bit) from the committed G, under the standing DIET#1 ruling
(review/witness-diet-diet1-signoff.md; machine_constraint_hash moves, all
else byte-identical). This is a CONTENT rung: committed cube content
7,362 → 7,064 bits/row-equiv, w_vars STAYS 4,096 and mosaic ℓ STAYS
log_t+13 (ℓ falls only below the 4,096 content boundary, which this rung
does not cross).

- Rows 1–3 (VS): m = 2·2^11 = 4,096 UNCHANGED (w_vars unchanged); rounds
  32/12 and errors exactly as after DIET#1.
- Rows 12–13: ℓ = log_t+13 UNCHANGED; ℓ′ = ℓ−8 follows.
- Rows 14–16: μ0, S, rate UNCHANGED (params_for_log_len(ℓ−8) same step).
- Rows 4–11 (memory arguments): UNTOUCHED — aux geometry identical.
- Net R1CS rows: s1 −(a_rom+4) −... = −5 at a_rom=6 (state.out_pc folded
  into two packed s2 rows; takp/weffp/sel.pass replaced by select-equality
  pairs); s2 flat. NO ledger row is driven by the R1CS row count (only by
  w_vars, ℓ, aux geometry), so the table above is unchanged.

Same-language argument (stronger than DIET#1's): for bmux (T1/T2), amux
(D1), wdel (WDEL) and taken/weff (TAKP/WEFFP), the removed product columns
were DETERMINED by their rows (C-sides), and each selector is a BIT (a
linear form evaluating to 0 or 1: s_imm, class[AUIPC], TAKB, or the
disjoint-arm selectors {CONDOH[0..6), class[ALU]} and {EOH[k1], EOH[k2]});
on a bit-valued selector the two-arm select-equality pair
(s·(anchor⊕x₁)=0, (1⊕s)·(anchor⊕x₂)=0) is IDENTICALLY equivalent to the
old product+linear form on the surviving columns — the accepting
projections agree everywhere, not just on the one-hot domain. For the RSEL
arm (outmux source 11 = RSELB ? shift_out : rs1v, a data mux under the
SELS[11] outer select), the conjunction SELS[11]·RSELB is pinned by ONE
new product row onto the new bit RSELG, and the guarded pair (RSELG →
OUT = shift_out; SELS[11]⊕RSELG → OUT = rs1v) is vacuous wherever
SELS[11] = 0 (RSELG = 0 forced), exactly matching the old seleq[11] row's
guard; op = PASS can occur on non-ALU rows in the ROM, so the sel.imm and
taken.alu arms case-split on class[ALU] rather than on OPOH[PASS].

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

Standing parameters (params.rs, rc10): rate 1/8 (`log_inv_rate` = 3),
S = 149 queries per committed level, dims schedule chosen per n; worst
DEPLOYED size is n = 23 packed K-elements (sha256-merkle-path at 2^12
cycles: ℓ = 30, n = ℓ−7 = 23, dims [(17,6),(14,3)], R = 1), with the
envelope corner at n = 33 (dims [(25,8),(20,5),(15,5)], R = 2). One proof
carries THREE Ligerito openings — G, and ROM/RAM0 against the preprocess
keys — so the row-15 union runs over every PARTIAL (not fully revealed)
level of all of them: at most L = 9 at the envelope corner, 3 at the
deployed worst.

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

**Row 15 — proximity/binding via queries (paper §6.1 unique-decoding bound;
PROVEN; NO proximity-gap conjecture; rewritten rc10 per the operator ruling
2026-10-20).** Level i commits column-wise RS: N = 2^e·2^{μ_i} distinct
tower-subspace points D_{μ_i+e} (e = log_inv_rate = 3 as landed), k = 2^{μ_i}
message symbols — exactly a Reed–Solomon code, minimum distance the classical
PROVEN d = N − k + 1. The paper's own security statement (§6.1: "every round
of its protocol has soundness error at most 2^−120, and this bound uses only
proven proximity gaps for Reed–Solomon codes within the unique-decoding
radius") prices the per-query proximity test at the unique-decoding radius:
one uniformly drawn query position catches a cheating column with probability
at least 1 − (1+ρ)/2, so S independently drawn queries leave per-level error

  ε_level = ((1+ρ)/2)^S, ρ = 2^−e = 1/8 ⟹ ε_level = (9/16)^149 = 2^−123.68
  (provable_bits = S·log2(2/(1+ρ)) = 149·0.830075 = 123.68 bits/level).

This RETIRES the pre-rc10 form (R+1)·4^−S, which priced a binding-only
event (two distinct codewords agreeing on < 1/4 positions) and was
OPTIMISTIC versus the provable proximity bound — at S = 64, rate 1/4 the
section-6.1 bound gives 64·log2(8/5) = 43.4 provable bits, not 120.

Composition across the protocol: the S positions per level are drawn
(distinct, rejection-sampled) from transcript randomness AFTER the level
root is absorbed, and one proof carries three openings (G, ROM, RAM0), so
the query tests union over every PARTIAL level of the whole proof — a
level is partial when S < 2^{μ_i+e} rows; a fully revealed level (small
ROM/RAM0 tables, e.g. RAM0 at n = 6: 8 rows ≤ 149) contributes NO
proximity term (the verifier authenticates every leaf; binding rests on
the Merkle root alone). At most L = 9 partial levels exist in one proof
(G R+1 ≤ 3, ROM R+1 ≤ 3, RAM0 R+1 ≤ 3 at the n ≤ 33 envelope corner):

  ε_q ≤ L·((1+ρ)/2)^S = 9·(9/16)^149 = 180.9·2^−128 = 2^−120.48
      (envelope corner; L = 3 at the deployed worst ⟹ 2^−120.70).

Merkle binding, ROM framing (the ledger's declared model since D6 — the
ledger's charter is the QROM, Fiat–Shamir via SHA-256): every opened row
authenticates by a SHA-256 path; a forged row forces a uniform 256-bit
digest match, union over ≤ L·S·(μ+e) ≤ 9·149·28 = 37,548 digest equations
≤ 2^−243.4. NEGLIGIBLE. ε15 = L·((1+ρ)/2)^S + negligible.

CR-only framing (conservative alternative, NOT the declared model): the
union over opened ROWS, (rows)·2^−128 — at S = 149 a multi-level proof
opens ~3·149 = 447 rows and this union alone is 2^−119.82 > 2^−120:
DECLARED GAP (release notes; magnetar.json security_bits_note). The CR-only
framing clears 2^−120 only for single-partial-level proofs (fibonacci:
149 rows + 20.1 RS units = 169·2^−128 = 2^−120.58).

**Minimum S under the section 6.1 bound (rc10).** Two bars, in units of
2^−128 with ℓ, ℓ′, μ0 the shape parameters (field rows all ≤ 2^−243 under
D6, negligible):

  bar 1 (per level):  S·log2(2/(1+ρ)) ≥ 120
  bar 2 (proof union): L·2^{128−S·log2(2/(1+ρ))} ≤ 256 at L = 9.

  rate 1/4 (0.678072 bits/query): bar 1 ⟹ S ≥ 177, bar 2 ⟹ S ≥ 182
  rate 1/8 (0.830075 bits/query): bar 1 ⟹ S ≥ 145, bar 2 ⟹ S ≥ 149
  rate 1/16 (0.912537 bits/query): bar 1 ⟹ S ≥ 132, bar 2 ⟹ S ≥ 135
    (S = 136 landed-margin: 135 clears with only 4.4 units = 1.7%).

LANDED (measured trade-off, pages/magnetar-rust/work/security-params/
params.md): rate 1/8, S = 149 — bits/level 123.68; 9-level union 180.9
units = 2^−120.48; deployed-worst (L = 3) 60.5 units = 2^−120.70.

**Totals (rc10, units of 2^−128; field rows at the 2^−256 scale = negligible,
quoted in units of 2^−128 only for the sum):**
- envelope corner (n = 33 G dims [(25,8),(20,5),(15,5)] R = 2, ROM/RAM0
  worst R = 2 each, L = 9 partial levels, S = 149): row 15 queries
  9·2^{128−123.681} = 180.9; rows 12–14 + Merkle-ROM ≤ 2^−243.2 scale —
  **total 180.9·2^−128 = 2^−120.48 ≤ 2^−120.**
- deployed worst (sha256-merkle-path at 2^12 cycles: G n = 23 dims
  [(17,6),(14,3)] R = 1, ROM n = 14 single level, RAM0 n = 6 fully
  revealed, L = 3): **total 3·2^{4.319} = 60.5·2^−128 = 2^−120.70.**
- small guests (fibonacci@4096: G n = 14 single partial level, ROM n ≤ 7
  and RAM0 fully revealed, L = 1): total 20.2·2^−128 = 2^−123.27; and the
  CR-only framing itself clears at L = 1 (169 units = 2^−120.58).

**Bytes per opening vs n** (S = 149, rate 1/8: rows Σ_i S·2^{ν_i(+1)}·16 +
paths S·Σ_i (μ_i+3)·32 + 3·32·μ0 + 32·R + 32; from params.rs — every proof
carries three openings: G at n = ℓ−7, ROM at n = rom_log−7, RAM0 at
n = ram0_log−7; levels with 2^{μ+3} ≤ 149 rows are fully revealed and
smaller than modeled):

| n | dims | bytes/opening |
|---|------|---------------|
| 12 | [(6,6)] | 196 096 |
| 14 | [(8,6)] | 205 824 |
| 16 | [(10,6)] | 215 552 |
| 17 | [(11,6)] | 220 416 |
| 20 | [(14,6),(11,3)] | 339 936 |
| 23 | [(17,6),(14,3)] | 368 832 |
| 33 | [(25,8),(20,5),(15,5)] | 1 246 944 |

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

**FLIP TOTAL (superseded at rc10 — see "RC10 SECTION-6.1 RECOMPUTE" below;
the flip-era numbers quoted here were computed under the retired optimistic
row-15 form at S = 64): field rows ≤ 2^-243.2 + PCS stack ≤ 2^-120.98
(CR-only framing) = ≤ 2^-120.98 ≤ 2^-120 as then derived.**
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

## RC10 SECTION-6.1 RECOMPUTE (security-params worker, 2026-10-20; operator ruling)

The D6/flip-era row 15 priced the query test with a BINDING-only argument
(two distinct codewords agree on < 1/4 positions ⟹ (R+1)·4^−S), which is
optimistic versus what the paper itself commits to. Paper §6.1: "We
configure Magnetar for 120 bits of provable security: every round of its
protocol has soundness error at most 2−120, and this bound uses only proven
proximity gaps for Reed–Solomon codes within the unique-decoding radius
[5]" (Ben-Sasson–Carmon–Haböck–Kopparty–Saraf, proximity gaps). The
provable per-query error of the proximity test within the unique-decoding
radius is (1+ρ)/2, so:

  provable_bits(S, ρ) = S·log₂(2/(1+ρ)) per level, and the proof-level
  union is L·((1+ρ)/2)^S over the L partial levels of the whole proof.

At the pre-rc10 parameters (S = 64, rate 1/4) that is 64·log₂(8/5) =
**43.4 provable bits** — the rc8/rc9 claim of 120 was NOT provable. rc10
lands rate 1/8, S = 149: 123.68 bits/level; 9-level envelope union
2^−120.48; deployed worst (L = 3) 2^−120.70. Candidate table and the
measured proof/time trade-off (fib@2^12, evm-erc20@2^12,
sha256-merkle-path@2^16; proof bytes / prove wall / verify min-of-15 /
peak RSS, shared-load interleaved run):

| setting | bits/level | union (L=9) | fib proof | evm proof | mk proof | mk prove | mk verify | mk RSS |
|---|---|---|---|---|---|---|---|---|
| rc9: 1/4, S=64 | 43.4 (NOT 120) | — | 342 924 | 618 784 | 591 888 | ~40 s | ~110 ms | 2.36 GiB |
| 1/4, S=182 | 123.41 | 2^−120.87 | 501 516 | 1 181 408 | 1 033 680 | 40.5 s | 148 ms | 2.36 GiB |
| **1/8, S=149 (LANDED)** | **123.68** | **2^−120.48** | 476 012 | 1 043 136 | 929 040 | 49.6 s | 145 ms | 3.04 GiB |
| 1/16, S=136 | 124.11 | 2^−121.24 | 491 404 | 996 896 | 901 648 | 61.4 s | 180 ms | ~3.6 GiB |

Rate 1/8 wins: proofs 8–12% smaller than rate 1/4 at equal verify time;
rate 1/16 loses verify AND prove for a ≤ 3% further proof gain (its
fully-revealed small-table openings grow: rows 2^e·2^μ). The verifier now
DERIVES the bound from the vk-derived LigeritoParams and rejects any
configuration under 120 provable bits (mprove/pcs.rs
`check_derived_security`); magnetar.json declares
`parameters: {queries: 149, rate: 0.125}` pinned equal to the engine
constants by test. The D6 pcs-confirmation/envelope-extension paragraphs
above stand as HISTORY at S = 64; where they say "CR-only framing
≤ 2^−120.98", read the rc10 numbers here. Declared gap (release notes):
the CR-only Merkle framing no longer clears 2^−120 for multi-level proofs
at S = 149 (2^−119.82 at L = 3); the ROM/QROM framing — the ledger's
declared model since D6 — carries the claim at 2^−120.70 deployed /
2^−120.48 envelope.

## ENVELOPE EXTENSION TO n ≤ 36 (soundness engineer s9, 2026-10-21; row 15 + rows 12–14/16 recheck)

Extends the proven envelope from n ≤ 33 (R ≤ 2) to n ≤ 36 (R ≤ 3 for
34 ≤ n ≤ 36, R ≤ 2 frozen below) for the paper-scale tape-heavy shapes.
**Parameters S = 149 and rate 1/8 are UNCHANGED** — the derivation below
shows the row-15 union still clears 2^-120 at the extended corner, so no
release-timing decision is triggered and every n ≤ 33 schedule (hence every
landed proof byte) is untouched.

### Geometry correction (which real shapes actually hit the corner)

The commissioning note anchored the extension on "fibonacci 2^20 needs
l = 34": that conflates the mosaic width l with the Ligerito index n = l − 7
(PACK_VARS = 7, 128 bits packed per K element). The measured ladder
(envelope_probe, crates/mprove/examples/envelope_probe.rs, run against the
landed layout registry at rc111):

| shape | l | G index n = l−7 | schedule | R |
|---|---|---|---|---|
| fib-scale 2^18 | 32 | 25 | [(19,6),(15,4)] | 1 |
| fib-scale 2^19 | 33 | 26 | [(20,6),(15,5)] | 1 |
| fib-scale 2^20 | 34 | 27 | [(21,6),(18,3),(15,3)] | 2 |
| fib-scale 2^21 | 35 | 28 | [(22,6),(18,4),(15,3)] | 2 |
| fib-scale 2^22 | 36 | 29 | [(23,6),(19,4),(15,4)] | 2 |
| stream-copy-class 2^20 (output tape 2^17) | 41 | **34** | [(28,6),(23,5),(19,4),(15,4)] | **3** |
| stream-copy-class 2^21 (output tape 2^18) | 42 | **35** | [(29,6),(24,5),(19,5),(15,4)] | **3** |
| stream-copy-class 2^22 (output tape 2^19) | 43 | **36** | [(30,6),(25,5),(20,5),(15,5)] | **3** |

So pure fibonacci traces sit INSIDE the rc111 envelope through 2^22 (the
fib 2^20 blocker is memory, s8's half of the v6 gate). The n = 34/35/36
corner is reached by the TAPE-heavy paper shapes — mosaic l is
max(log_t + log_total_cols, widest aux component) and the output-tape aux
tables (AUX_WPJ at t+3+log_l2, AUX_CNT) push l to log_t + 14 + (log_l2 − 3)
once the output exceeds the fixed segments — and by big-ROM guests
(a_rom = 15 at log_t ≥ 19 with log_l2 ≥ 18). Today `params_for_log_len`
rejects n = 34 loudly ("outside the proven envelope") and those proves
cannot start; this extension is the schedule half of the v6 gate.

### Schedule family (UNCHANGED) and the R-window rule

Family exactly as rc111: nu0 ∈ 6..=8, deeper nu ∈ 3..=5, stop at the first
mu ≤ 15, minimize modeled bytes (lex tie-break). At n ∈ {34,35,36}:
mu0 = n − nu0 ∈ {26,…,30}, and mu0 > 25 = 15 + 2·5, so TWO chops can never
bottom out: **R ≥ 3 is forced**; three chops suffice (mu0 − 15 ≤ 15 = 3·5):
**R = 3 is admitted**. The chosen schedules are the min-bytes ones listed
above (B(34) = 923,040, B(35) = 1,008,960, B(36) = 1,099,648 bytes per G
opening; S = 149, rate 1/8).

Alternatives REJECTED (kept as record):
- *Relax the bottom to mu ≤ 18* (R ≤ 2 at n = 34): the bottom level stays
  partial (2^21 rows ≫ 149), so every query pays S·(mu+3)·32 path bytes for
  a taller tree and saves nothing — strictly worse bytes per opening.
- *Widen deeper nu to 6..=8* (one big chop, R = 2): level-1 opened rows
  S·2^(nu+1)·16 balloon (nu = 8 at mu0 = 28 costs 149·512·16 ≈ 1.22 MiB vs
  343 KiB for three small choppers) — the byte model prefers small choppers
  and the derivation gains nothing (L is bounded either way).

R-window rule (the `admissible_schedules` filter): **dims.len() ≤ 3 for
n ≤ 33 (frozen — byte-identity of every landed shape), dims.len() ≤ 4 for
34 ≤ n ≤ 36, n ≥ 37 rejected loudly.** Freezing below 34 is load-bearing:
model enumeration shows a global len ≤ 4 filter would FLIP the chosen
schedule at n = 30..33 (e.g. n = 33 gains [(27,6),(22,5),(17,5),(12,5)]),
silently altering rc111 shapes' proof bytes. The freeze is a stability
commitment, not a soundness claim — soundness below is derived for the
WORST admissible proof in the whole window, R = 3 included.

### Row 15 at the extended corner (S = 149, rho = 1/8 — UNCHANGED)

Partial-level inventory of one proof, worst case admissible under the vk
gates (Vk::check_c3: log_rows_rom ≤ 30, log_words_ram ≤ 34) and the
schedule filter:

- G: R + 1 ≤ 4 partial levels (every level has mu ≥ 15 ≫ log2(149) − 3,
  so none is fully revealed);
- ROM: rom n = a_rom + 1 ≤ 31 → R ≤ 2 → at most 3 partial levels;
- RAM0: ram0 n = log_words_ram − 1 ≤ 33 → R ≤ 2 → at most 3 partial levels;
- fully revealed levels (S = 149 ≥ 2^(mu+3) rows, i.e. mu ≤ 4 — e.g. RAM0
  at n = 6) contribute NOTHING (verifier authenticates every leaf).

  **N_LVL ≤ 4 + 3 + 3 = 10.**

Union: 10·((1+rho)/2)^149 = 10·2^−123.681 = 200.9 units of 2^−128 =
**2^−120.36 ≤ 2^−120** — clears with 0.36 bits of margin (200.9/256 =
21.5% of the 2^−120 budget; the landed n ≤ 33 corner carries 180.9 units =
2^−120.48). Real extended-corner proofs carry fewer partial levels
(G 4 + ROM 1 + RAM0 0 = 5 → 2^−121.0 at the paper shapes).

Margin judgment (the commissioning note asked for one): the note's anchors
N_LVL = 10/11/12 at n = 34/35/36 (→ 2^−120.36/−120.20/−120.06) assumed R
grows one per n; the family + filter pin R = 3 at EVERY n ≤ 36, so
N_LVL = 10 everywhere in the window and the 0.06-bit case does not exist.
0.36 bits ≥ the proposed 0.3-bit floor → **ships at S = 149 with NO
per-shape S(n) floor** (an S(n) floor would cost 2^(nu0)·16 + Σ(mu_i+3)·32
bytes per extra query — ~5.2 KiB/query at n = 36 — for margin the union
already has). The honest guard going forward is not a typed floor but the
VERIFIER-DERIVED union gate (below): it recomputes N_LVL from the vk and
statement geometry of every proof and rejects any configuration whose
union exceeds 2^−120 — a future L growth must re-derive this row first.

### Rows 12–14 and 16 recheck at the extended corner (l = 43, l' = 35, mu0 = 30, R = 3, S = 149)

Field terms, units of 2^−256 (D6: all challenges F256):
- row 12 (mosaic batch, sharp linear-form): 2l + 1 = 87;
- row 13 (ring switch, l' = l − 8): 2l' + 2 = 72;
- row 14 (Ligerito eval arg): 2·mu0 + S(R+1) + R + 2 = 60 + 596 + 5 = 661;
- **total 820 units of 2^−256 = 2^−246.4. NEGLIGIBLE.**
- row 16 (FS multiplier): N_ch ≤ 3·mu0 + 128 + S(R+1) + 2(R+1) + l + l' + Nc
  < 2^11 — multiplies only the field rows at the 2^−256 scale; absorbed
  (D6 treatment note).

### Merkle binding recheck at the extended corner

Declared ROM framing: a forged row forces a uniform 256-bit digest match;
union over ≤ S·Σ_partial(mu + e) digest equations across all three
openings: 149·(102 + 69 + 69) = 35,760 ≈ 2^15.1 equations →
**2^−240.9. NEGLIGIBLE.** (Arithmetic note: the rc10 paragraph's
"37,548 ≤ 2^−243.4" exponent was a slip — 37,548 = 2^15.19, so that union
is 2^−240.8; same conclusion, corrected here.)

CR-only framing (the DECLARED GAP, not the model): the union over opened
rows ≈ 124k ≈ 2^16.9 → 2^−111.1 at the corner — the gap WIDENS with the
extension, as it already did from L = 1 to L = 3 at rc10. The declared
model remains the ROM/QROM framing (ledger charter: QROM, Fiat–Shamir via
SHA-256). Release notes carry the widened gap number.

### Verifier derivation (no typed trust) — the extended gate

`check_derived_security` keeps the per-level bar (provable_bits ≥ 120 from
the params under verification). NEW `check_derived_proof_union` (called
once per C3 verify): derives all THREE openings' params — G n from the
statement geometry (mosaic_layout_for(a_rom, log_t, extra) → l − 7), ROM n
from the vk (log_rows_rom, cols_rom → padded table log − 7), RAM0 n from
the vk (log_words_ram − 1) — counts each opening's partial levels
(queries < 2^(mu+log_inv_rate)) and rejects when
`rs_proximity_units(N_LVL, S, rho) > 2^−120` i.e. N_LVL·((1+rho)/2)^S > 2^−120.
MAX_PARTIAL_LEVELS = 10 remains the prover-side budget constant (and the
derivation bound above); the VERIFIER trusts no typed count — it derives
N_LVL per proof.

## TAPE BIT-SLICED EQM ROUTING (2026-10-22, tape-route seat 2): the WPJ
## one-hot cube is REMOVED (closes gap tape-output-length-ceiling)

### What changed and why

The tape stage's WPJ aux component committed a one-hot over the
(u:log_t, j:3, q:lq) cube — a G block of 2^(log_t+3+lq) BITS (2^37 bits =
the whole 16 GiB cgroup at log_t=18, lq=16; the 65,536 B @ 2^18 OOM in
pcs build_g). It is replaced by lq SMALL "eq-match" components

  EQM_k(u, j:3, qt:1) = eq(qt, qb_k(u,j)) = 1 ⊕ qt ⊕ qb_k(u,j),
  qb_k(u,j) = bit k of OFF(u)+j = OFF_k(u) ⊕ j_k ⊕ CJ_k(u,j),

each of log_len log_t+4, total G growth lq·2^(log_t+4) BITS — linear in
log_t and lq (16 MiB at log_t=18/lq=16; 64 MiB at log_t=20/lq=20 — the
ABI's 1 MiB corner). AUX_WPJ (104) and AUX_CNT (107) are GONE; codes
AUX_EQM+k (120..120+lq) replace them. Protocol change: proof bytes move
(a NEW byteid baseline is recorded with it).

### The binding inventory (every WPJ binding kept, mapped to its carrier)

Old S-check → New carrier (all other stage pieces — S1v/S1c/S1t/S4c/
S6'/S7/D1–D4 and the tape-scan twist stage — are UNCHANGED):

- S4v (q = OFF(u)+j as integers on support) → STRONGER, UNCONDITIONAL:
  S4b (below) pins EQM_k = 1+qt+OFF_k+j_k+CJ_k for ALL (u,j,qt,k<lq);
  with S4c (CJ is the carry chain of OFF(u)+j) and OFF boolean (PCS), the
  qt-extension of EQM_k at qt=0/1 hands the eq(·,qb_k) factor its exact
  boolean match table — qb is pinned to be the true bit decomposition of
  OFF(u)+j everywhere, not merely on the emission support.
- S5 (support ⊆ j < len(u)) → INHERENT: the emission flag no longer
  exists as a committed selector. It is CONSTRUCTED inside S2n/S3n as
  E(u,j) = Σ_l LH(u,l)·[j<l], and LH is pinned to be the one-hot of the
  trace len(u) by S6' (boolean, exact-one, value-tied to LF5) with S1t
  tying LF5 to the W tape segment and s1 owning the segment semantics
  (LEN = a1, bytes = low bytes of a0).
- S2a'/S2b' (Σ_{u,j} WPJ = [q < out_len] as values, exactly once) →
  S2n: one sum-check over (u, j:3, l:4, q:lq) proving, at a random τ_q,
    Σ_q eq(τ_q,q)·( Σ_{u,j,l} LH·[j<l]·Π_k EQM_k(u,j,q_k)
                     + [q < out_len]·δ_{0}(u,j,l) ) = 0.
  Since EQM is binary (eq(q,qb) = δ(q,qb) on the boolean cube) this is
  Σ_{u,j} E(u,j)·[qb(u,j) = q] = want(q) as an MLE identity in q — the
  same exactly-once coverage as S2a'+S2b', with the PUBLIC want table
  (LessThan closed form) replacing the committed CNT bits.
- S3 (routed byte: Q8(q(u,j),b) = PB8(u,8j+b) on support) → S3n: over
  (u, j:3, l:4, q:lq, b:3) at random (τ_uj, τ_q, τ_b),
    Σ eq(τ_uj)eq(τ_q)eq(τ_b)·LH·[j<l]·Q8(q,b)·Π_k EQM_k
    + Σ eq(τ_uj)eq(τ_q)eq(τ_b)·LH·[j<l]·Π_k EQM_k·PB8(u,8j+b) = 0.
  The eq collapse Σ_q eq(τ_q,q)·eq(q,x) = eq(τ_q,x) (boolean x; both
  factors multilinear) reduces the claim to
    Σ_{u,j,b} eq(τ_uj)eq(τ_b)·E(u,j)·eq(τ_q,qb(u,j))·( Q8(qb(u,j),b)
                                                + PB8(u,8j+b) ) = 0,
  and eq(τ_q,x) ≠ 0 for boolean x except with prob ≤ lq/|K| — the same
  routed-byte binding as S3, byte-for-byte.
  [CORRECTION 2026-10-22, tape-route seat 3, before any code carrying the
  row shipped: the first writing of this row gated the PB8 product with
  δ_0(q) instead of eq(τ_q,q)·Π_k EQM_k. That form does NOT sum to zero
  for the honest prover: the q-collapse leaves P1 carrying the factor
  eq(τ_q,qb(u,j)) while the δ_0-gated P2 collapses to Σ E·PB8 without it,
  so the claimed 0 is false (observed as verify RoundSumMismatch at the
  S3n sum-check). The corrected P2 carries the same eq(τ_q,q)·Π_k EQM_k
  q-router as P1 so both collapses share the factor; degree bound
  unchanged (both products lq+6 factors), field terms unchanged, binding
  unchanged. S2n's δ_0(u,j,l) form is correct as written — there BOTH
  sides collapse through Σ_q eq(τ_q,q)·(regroup-by-q) and the δ_0 only
  kills the (u,j,l) replication of the public want term.]
  [ORDERING + SPARSE DRIVER 2026-10-22, tape-route seat 6: the S2n cube
  is (q: lq, j: 3, u: lt, l: 4) and S3n is (q: lq, b: 3, j: 3, u: lt,
  l: 4) — q binds FIRST. The identities above are cube sums and are
  invariant under variable reordering; only the factor pos and round
  order change (proof bytes move, vk/public do not — byteid after shows
  exactly the 17 tape-carrying guests' proof.bin move). Prover-side, the
  S2n P1 / S3n P1+P2 walks carry an out-of-band sparse DRIVER hint
  R = {(q, j, u) : j < len(u), q = OFF(u)+j} (one-hot per emission row).
  The walk is exact because R is PAIR-CLOSED in this order: a round-r
  half-index pair may be omitted only when some product factor vanishes
  at BOTH of its points; at q-rounds the pairs where every factor is
  side-nonzero are exactly the R fibers (EQM_k, k≠r, forces q_k = qb_k
  on both sides), and once q is challenge-bound every folded eq/EQM
  factor is nonzero at both boolean values (eq(τ,0) = 1+τ, eq(τ,1) = τ),
  so LH/[j<l] are the only zero sources and the R fibers cover their
  side-nonzero pairs through the j/u/l rounds (l/b sweep free). A wrong
  hint can only change round polynomials — detected by the verifier's
  round-sum check, never a silent value change; empty-support hints are
  ignored (degenerate zero-output stages). Verified bit-identical to the
  materialized builder in msumcheck tests and via MAGNETAR_DIFF_REF.]
- NEW S4b (the router's own pin, replacing nothing): over
  (u, j:3, qt:1, k:5) with public k-selectors δ_{k0} (Small) and
  [k < lq] (Small; the cube carries k:5 = the OFF/CJ slice width, lq ≤ 20
  ≤ 32 by the ABI),
    Σ eq(t)·( Σ_{k0<lq} δ_{k0}(k)·(EQM_{k0}(u,j,qt) + 1 + qt)
             + [k<lq]·(OFF_k(u) + jbit_k(j) + CJ_k(u,j)) ) = 0.
  Pins EQM_k = 1 ⊕ qt ⊕ OFF_k ⊕ j_k ⊕ CJ_k for every k < lq; every factor
  is a committed table (EQM/OFF/CJ) or public (eq, deltas, qt-bit).

Why coverage/routing is COMPLETE without WPJ: S4b+S4c+S6'/S1t make qb the
true decomposition of OFF(u)+j and E the true [j<len(u)]; S3n+D1+D4 place
output[qb(u,j)] = tape byte on the emission support; the scan twist stage
(unchanged) pins OFF(u+1) = OFFS(u), S1 pins OFFS(u) = OFF(u)+len(u),
D2/D3 pin OFF(0) = 0 and OFFS(last) = |output| — so the emission ranges
[OFF(u), OFF(u)+len(u)) chain-tile [0, |output|) exactly once, and S2n
additionally states the exactly-once count directly against the public
want. A forger must now break a low-degree identity at a random point
(SZ), a committed-bit consistency sum-check, or the PCS binding.

### Field-term recompute (supersedes the TwistTape row of the FLIP table)

9 sum-checks (S1v,S1c,S1t,S2n,S3n,S4b,S4c,S6',S7); worst envelope n=20,
lq=20: rounds×deg = 25·3 + 30·4 + 32·3 + 47·23 + 50·26 + 29·3 + 33·4 +
29·4 + 26·4 = 3,111 units of 2^-256 (was 1,452; the increase buys the
O(lq·2^log_t) commitment). FLIP field total: 7,218 − 1,452 + 3,111 =
8,877 units ≈ 2^-243.0 — still ~123 bits under the binding term;
NEGLIGIBLE, verdict unchanged. Verifier cost: every S2n/S3n public factor
is a closed form (EqAt/DeltaZero/Small ≤ 7 vars/LessThan O(lq²)); the
verifier never touches 2^lq or 2^log_t material — no work grows with
out_len beyond the output bytes themselves (D1 folds them).

## ROUTE A ENCODER-BASIS NOTE (tensor/subspace-monomial, 2026-10-26, s10 route-a; root sign-off review/route-a-signoff.md)

On 2026-10-26 the RS encoder's message basis moved from subspace-LAGRANGE
(Gao–Mateer interp over D_mu) to the paper's SUBSPACE-MONOMIAL tensor
basis (message value v_b rides TensorPoly_b = prod_{i in bits(b)} g_i,
g_0 = X, g_{i+1} = g_i^2 + g_i(tau_i) g_i — Ligerito.jl expand_basis).
The TensorPolys are unitriangular in the monomial basis (leading degree
X^b < X^{2^mu}), so they span the SAME degree-<2^mu space over the SAME
domain D_{mu+3}: the committed object is the SAME [8*2^mu, 2^mu] RS code
(rate 1/8, S=149 per level) with a different GENERATOR MATRIX. Rows
12–16 re-checked, UNCHANGED IN SUBSTANCE: row 12 counts opened linear
equations (unchanged counts), row 13 is the field-composition argument
(basis-orthogonal), row 14's (2mu0 + S(R+1) + R + 2) bound is the
g-sumcheck degree/query structure over the same cube (the tensor rows
are a basis change of the same function space, pinned in-tree by
tensor_row_matches_encoder and g_closed_form_matches_materialized on
both bases), row 15's distance/proximity ((1+rho)/2 per query,
unique-decoding radius) is a property of the code, not the generator
matrix, and row 16's challenge-draw count is unchanged (identical
transcript structure). What moves BY DESIGN: codeword VALUES, hence all
prove-time commitment roots and proof bytes (fresh byteid baseline
recorded with this landing). What must NOT move: vk bytes (cm_ROM/
cm_RAM0 preprocess commitments stay Lagrange-basis) and the public json —
both asserted byte-identical across the landing battery.

## RS-0 RECOMPUTE (round-slim s19, 2026-10-27): per-round degree schedules — tape row 3,111 -> 1,652 units, Shout row 900 -> 430; every affected row moves DOWN

Dated note per the ledger rule (rows monotone DOWN; no row moves up; the
D6 recompute paragraphs above stand as history where superseded).

The compact sum-check engine and its verifiers now use the TRUE per-round
degree d_r = max over products of #{factors whose pos covers cube variable
r} instead of the uniform rounds x max-deg product: the prover emits d_r+1
coefficients per round (the coefficients above d_r were exactly zero), the
verifier enforces the same schedule derived from public structure
(FacKind::Base/Derived pos, PubTab positions for Public, the ROM cube
prefix for Rom; sc_round_degs), and the knowledge error of every
compact-engine row is now quoted as Sum_r d_r/|K| — the paper's Lemma-2
per-round accounting — which is at most the old term termwise. Byte
effects: proofs only (tighter round messages; ~2% smaller at e16/e18);
vk and public byte-identical (battery-classified; fresh baseline
benches/byteid/baseline-rs0.sha).

- TwistTape row: 3,111 -> 1,652 units of 2^-256 at the worst envelope
  (lt=20, lq=20, tape_alloc=7), pinned in-tree by
  tape_round_degree_schedules_pinned: per-SC Sum d_r in wire order
  [S1v 50, S1c 95, S1t 76, S2n 531, S3n 603, S4b 63, S4c 104, S6' 78,
  S7 52] replacing [75, 120, 96, 1081, 1300, 87, 132, 116, 104]. The two
  structural rows: S2n 47 rounds x deg 23 -> Sum d_r 531 (d = 2 on the
  q-rounds — the largest-support rounds — 21 on j/u, 2 on l); S3n 50 x 26
  -> 603 (d = 3 on q, 2 on b, 23 on j/u, 2 on l).
- Shout row: 900 -> 430 units at the same envelope (H1 105 unchanged,
  H2 105 -> 70, H3 72 -> 48, H4 105 unchanged, H5 84 -> 56, H6 69 -> 46;
  H1/H4 carry eq over the full cube + OHF^2/OHF-value products, d_r = 3;
  the encoding stages are degree-2 per round).
- FLIP field total: 8,877 -> 6,948 units of 2^-256 (still ~2^-243.4 at
  the F256 scale) — NEGLIGIBLE, dominated by the binding terms exactly as
  before. Rows 1-3 (VS), the twist I/oh/ne/bb bespoke walks (already
  per-phase degrees), Router/State, and rows 12-16 are UNCHANGED.
- Measured landing (fib e16/e18 interleaved paired-CPU A/B N=3, gates
  beelink2-feef1c2f45b7abdffb5f1b1c446ef6ed battery + rs0-ab 16/3 +
  rs0-ab 18/3): whole-prove CPU pairs e16 [1.071, 0.996, 0.983] /
  e18 [0.970, 0.998, 1.020] (neutral-to-positive, host floor +-4%);
  proof bytes -14,560 B (-1.97%) at e16 and -15,584 B (-1.99%) at e18;
  RSS flat; verify flat; vk identical; cross-version rejection holds
  (uniform-era proofs fail the per-round length check, DegreeTooHigh
  class). Stage-local walls (e16 run-1): tp:S2 3.4x, tp:S3 1.6x,
  tp:S4 1.6x, tp:S6 1.9x faster.

## RS-3 RECOMPUTE (round-slim s21, 2026-10-27): H1+H2+H4 merged into ONE same-cube sum-check — Shout row DOWN 160 units (H124 265 -> 105); every affected row moves DOWN

Dated note per the ledger rule (rows monotone DOWN; no row moves up).

The three shout sum-checks that share the (u: log_t, m: a_rom) cube —
H1 (one-hot: OHF^2 + delta_0), H2 (value tie OHF*MF = PF), H4
(pointwise fetch-row = ROM-row) — are now ONE sum-check over that same
cube: each arm keeps EXACTLY its old summand at its own fresh eq point,
batched by the F256 challenges alpha2/alpha4 (drawn after the points,
before the rounds; they ride the arm's eq factors as CFactor::Eq.scalar,
positions unchanged). Deviation survival d1 + alpha2*d2 + alpha4*d4 = 0
is a degree-1 polynomial in two independent F256 challenges: <= 2^-256
(Schwartz-Zippel). The old H1's two identical [eq, ohf] products cancel
identically in characteristic 2 (X + X = 0 in every round coefficient
and the rebuilt final; pinned in-tree by h1_char2_cancellation_pinned)
and are dropped — the summand is unchanged as a polynomial. Instances
6 -> 4; shout rounds 180 -> 110.

- Shout row: H1+H2+H4 = 265 -> 105 units (Sum d_r = 3 on u- and
  m-rounds; d = 3: eq + OHF + the arm's second table). Pinned in-tree
  by shout_round_degree_schedules_pinned at lt=20, a_rom=15, pcav=4,
  fav=5: [105, 48, 53, 46] = 252 vs the pre-merge wire's as-measured
  [90, 70, 48, 105, 53, 46] = 412. TWO STALE FIGURES IN THE RS-0 NOTE
  CORRECTED by that same measurement: H1 is 90 (u-rounds 3, m-rounds 2
  — "H1 105 unchanged" was a hand figure), and H5 is 53 at this
  envelope (its top b-rounds sit at degree 1 whenever
  fetch_alloc_vars < lw; H5's number is layout-dependent). H2/H3/H4/H6
  confirmed exact. The -160-unit merge delta is layout-independent.
- FLIP field total: 6,948 -> 6,770 units of 2^-256 on the corrected
  basis (6,948 - 430 + 412 - 160), still ~2^-243.4 at the F256 scale —
  dominated by the binding terms exactly as before. No other row moves.
- Byte effects: proofs only (fresh transcript order after gam + 4 shout
  SCs + tighter round messages: -5,064 B at e16 / -5,528 B at e18,
  deterministic); vk and public byte-identical (battery-classified,
  fresh baseline benches/byteid/baseline-rs3.sha).
- Measured landing (battery gate beelink2-45cf497e09060cdb7da703804e2c8e89
  GREEN G1-G6; whole-prove rs3-ab 16/3 + 18/3 at a hot slice — NOT
  decision-grade: unchanged stages (tp:S2/S3/S4) swung +30-50% with
  shout, PSI 13-49; stage-local PSI-gated rs3-stagebench-ab 5/5:
  e18 shout pairs 1.095/1.041/1.059 head-faster on the 3 clean pairs,
  e16 neutral 0.85-1.15; predicted band 0.65-0.85x was a MISS,
  reported on the result page).

## RAM RE-SLICE d=3 -> 9 (representation s23, 2026-10-27): rows 4-8 units RISE ~2.6x, F256-ABSORBED — the monotone-DOWN rule is AMENDED for exactly these rows by the root ruling review/repr-stage1-signoff.md; every other affected row is FLAT or DOWN

Dated note per the ledger rule, WITH the ruling's explicit amendment: the
run's monotone-DOWN discipline was a guard on the 120-bit floor; the root
ruled (review/repr-stage1-signoff.md, GRANTED with conditions, 2026-10-27)
that the RAM field rows may rise because the floor is untouched — the
binding row of the total remains row 15 (RS proximity) at 2^-120.36, and
the field total after the rise stays deep under it at ~2^-242.7 (F256
absorbs; the charter is 2^-120 with ~2^133 headroom). NOTHING ELSE moves
up: rows 1-3 FLAT (w_vars/segs untouched), rows 6/9/10/11 FLAT, rows
12-16 DOWN at every shape whose l steps down (below), FLAT elsewhere.

The change (M1 of work/prove-rate/representation/03-migration-plan.md):
memwire.rs RAM_D 3 -> 9 at a = 27 — the paper's own SS4.4 free parameter
(committed aux d·K^(1/d) bits/cycle; §4.4 l.1038-1051), set to the derived
near-optimum instead of the legacy wiring constant. The RAM one-hot
components per sequence go 3x2^9 -> 9x2^3 (base-8 digits; w=3 keeps
genuine one-hot structure; d=a=27 is excluded by the paper's l.1052).
Same-language: for every execution the d=9 encoding exists and is unique
(the address's base-8 digits); the accepting (public, witness) set is
isomorphic; values on every surviving committed column bit-identical
(pinned in-tree by ram_reslice_satisfier_roundtrip_p0: chaos-corpus
round-trip address -> components -> digits == address, one-hot invariant
everywhere, every component-table bit flip breaks it; plus the full
message tamper sweep of ram_roundtrip_and_full_tamper at the wired d).

- Rows 4-8 EXACT (a=27, n=20, p=1; in-tree authority
  ram_reslice_stage_units_pinned, Sum d_r from round_degree on the SAME
  structure instances the verifier enforces): identities I2 208 -> 490,
  I3 208 -> 490, I1 x2 416 -> 980, bitbind x2 376 -> 940 (each of
  I2/I3/I1 = a(d+1) + n(d+2) = 208 -> 490; bitbind = (a+n)(d+1) =
  188 -> 470); ∆⋆ 6 x 80 -> 18 x 80 = 480 -> 1,440 (4n each,
  w-independent); nonempty 6 x 49 -> 18 x 43 = 294 -> 774 (w + 2n each
  at w = 9 -> 3). FAMILY TOTAL 1,982 -> 5,114 units of 2^-256 (+3,132;
  the 02-M1 page's ~2,164 -> ~5,200 figures are SUPERSEDED by this pin —
  they priced the four identity SCs at the PRE-RS-0 uniform rounds x
  max-degree (188 x 5 = 940) instead of Sum d_r, and priced nonempty at
  a flat 50).
- FLIP field total: rows 4-13 6,770 -> 9,902 units of 2^-256 = ~2^-242.7
  at the F256 scale (was ~2^-243.4) — NEGLIGIBLE, dominated by the
  binding terms exactly as before. The F128 return stays blocked (now
  ~9,900 units vs the 256-unit bar, M1 trades against F128 per 02 §M6).
- Rows 12-16 at the shapes whose l steps DOWN (fib-class a_rom=6,
  log_l2 <= 3: l = log_t+13 -> log_t+12 at EVERY scale e12-e24 —
  geom.py --diet ram9, the authority instrument, pinned in-tree by
  ram_reslice_mosaic_closure_pinned): batch rounds l and ring l' = l-8
  each drop 1; row 14's (mu0, S) recompute from params_for_log_len at
  n = l-7 one step smaller; row 15 same S/rate unique-decoding bound
  (N_LVL equal or fewer); row 16 N_ch shrinks with mu0. ALL DOWN.
  THE HONEST FORK (recorded per the ruling): keccak-class a_rom=6,
  log_l2=8 sits EXACTLY at the 4,096-bit content budget (7,024 - 2,928
  = 4,096) — greedy suffix-alignment waste keeps l = log_t+13 (FLAT;
  pinned), so keccak-class memory wins come from the aux tables only
  until M2. a_rom=12 steps 14 -> 13; a_rom=15 FLAT (OHF-dominated).
- Byte effects: proofs MOVE on the twist block (18 ∆⋆ + 18 nonempty
  + bitbind counts re-shape; l-driven rows move at fib-class shapes) —
  fresh baseline benches/byteid/baseline-ram9.sha; vk and public
  byte-IDENTICAL (battery-classified: machine_constraint_hash FLAT —
  the s1/s2 matrices never reference aux components; the vk's
  machine_config_hash carries exactly that constraint hash, so the vk
  does not move at all).

Total at the envelope corner: UNCHANGED in substance — the binding row
is 15 at 2^-120.36 (the RS proximity row is geometry-locked at S/rate
unchanged; row 12's l-drop only tightens it), the field rows sit at
~2^-242.7 three orders past the charter. Condition (1) of the ruling
holds without intervention: no geometry of this change touches the RS
proximity row itself.

## OUTPUT TAPE RETIREMENT — the output channel returns to the paper's construction (representation s24, 2026-10-28; the root ruling review/repr-stage2-signoff.md, GRANTED WITH CONDITIONS; derivation page 05 governs)

WHAT RETIRES (the row migration this note records, per the ruling's
condition 3): the OUTPUT-TAPE ADDITION — machinery the paper never had
(00-paper-model §5: outputs bind as public data, §5.1 l.1288-1293 +
Remark 4; sub-word byte placement is the store Router's own identity,
§5.4 l.1498-1545, "commits to no additional polynomials", l.1518).

- ROW 6 (BinaryTwist output tape, p=0) DIES with its whole stage: the nine
  bit-sliced-EQM sum-checks S1v/S1c/S1t/S2n/S3n/S4b/S4c/S6'/S7 (RS-0's
  pinned 1,652 units) and the D1-D4 binds.
- THE TAPE-SCAN LINK rows DIE (10 instances, 588 units): the permutation-
  forgery closure is SUBSUMED by the OWT's position-exact random-point
  window fold (misplaced, duplicated AND permuted emission bytes all
  break it — derivation page 05 §2).
- Columns: the `tape` segment (69 bits, pinned 128 alloc) and its 13 aux
  component tables (~640 bits/row-equiv + the Q8 length table) leave the
  committed G; the OhTape/IncTape aux ids leave the registry. Committed
  content at the engine shapes: 4,016 -> ~3,4xx bits/row-equiv (geom.py
  --diet ram9-tape2, the authority instrument) — keccak-class STEPS
  l = log_t+13 -> log_t+12 (pinned in-tree: ram_reslice_mosaic_closure_
  pinned; the stage-1 honest fork resolved), fib-class keeps +12 with
  margin. The two largest prover walks (S2n/S3n, 2,381 units) die.

WHAT RISES (F256-absorbed, monotone UP in units, both inside the ruling's
declared amendment class — same class as stage 1; the rows they replace
were vastly larger):

- RouterStore (row 10) widens: the width one-hot {SB,SH,SW,SD} extends to
  widths 1..=8 (the emission store's window [0, w), w = min(a+n, 8) — a
  change to the PUBLIC routing structure R, the same class of object as
  an R1CS matrix, hashed into machine_constraint_hash; Eq. 6's form is
  untouched). The h block goes 2 -> 3 bits: 12+n -> 13+n rounds; Sum d_r
  192 -> ~264 units.
- NEW OWT row (the output-window telescope): ONE plain sum-check over the
  cycle cube — summand Π_{c<9} comp_c(σ_c, j) · IncW(j) at the window-
  word point ρ27 = [rho_k(17) ‖ 0..01], claim = fold(out')(rho_k) ⊕
  eq(rho_k, wl)·H* with H* the final pending word (prover-claimed,
  validated by the public fold). Degree 10, n rounds: Sum d_r = 10n = 200
  units at n=20. Commits to NOTHING (its claims land on the existing
  OH_RAMW comps + IncW tables); the binding is EXACT (disjoint append ⇒
  XOR = concatenation inside the increments — the tape's own MMEM §2.3
  argument, re-homed on the RAM instance).

ROWS 4-13 FIELD TOTAL: 9,902 -> ~7,934 units of 2^-256 (~2^-243.6 at the
F256 scale) — DOWN ~1,968 units, the largest single cut since DIET#1.
The F128 return stays blocked (still ~40x over that bar at this scale).

TOTAL <= 2^-120.36 UNCHANGED: the RS proximity row (15) is untouched —
S/rate/PCS geometry unchanged; l DROPS at stepping shapes (keccak-class),
which only tightens rows 12-16 (batch rounds l, ring l-8, mu0, N_ch all
DOWN at those shapes). No row outside the declared amendment class moves
UP. The `out` binding stays EXACT (the OWT is a verifier-folded public
identity; no new error term).

vk: machine_constraint_hash MOVES (s1/s2: the emit.* rows in, tape.* out,
the window constants) — in the ruling's declared scope; every other vk
field frozen by construction and ASSERTED by the battery's G3 (cm_rom/
cols_rom: no ROM change — no expansion, no re-decode; cm_ram0: RAM0 =
dsegs only, the window is virgin-until-written; program_sha256: the
guest binaries are untouched — outputs byte-identical).

Guest-visible ABI: ECALL-3's semantics are UNCHANGED (append 1..=8 bytes
LE; the corpus models and outputs are byte-identical — the c3 battery's
expected_output pins and the mvm conformance cross-check both green).
The output window is machine-reserved at word 2^26 (bit 29 of the
aligned byte address set, bits 20..28 clear): a guest STORE whose
30-bit aligned address lands in the window faults (StoreToOutput) —
s1's store.excl tree mirrors it; soundness-critical (a guest writing
the window could XOR-correct it and separate the claimed `out` from
the emission stream). Guest LOADs from the window are harmless.

Honest accounting of the walk changes: the store walk's support gains
the emit cycles (~|out|/8 points — strictly smaller than the EQM+scan
support it replaces); the tp:* profile marks vanish; the OWT adds one
store-class walk (11 factor columns over T).

## RC19 SHADOW WINDOW (representation s26, 2026-10-28; the rc17/18 hidden-crash class fixed; derivation work/prove-rate/representation/10-shadow-window-derivation.md): rows 4-13 RISE ~+1,948 units, F256-absorbed; TOTAL <= 2^-120.36 UNCHANGED

Dated note per the ledger rule (rows monotone DOWN or F256-absorbed with
the total unchanged; the stage-1/2 amendments stand).

WHAT CHANGES: the stage-2 output channel's MACHINE-RESERVED RAM window
(bytes [2^29, 2^29+1MiB), Fault::StoreToOutput + the WEX exclusion tree)
violated the ABI — the commission's guest data memory is FLAT below 2^32
with no reserved region (a guest storing at 0x20000040 is legal; that
class was the check's hidden crash, crash-hunt 00-window-overlap).
ECALL-3 now appends into an EXECUTOR-SIDE SHADOW buffer (micro.rs); guest
memory is flat; the reference interpreter and the micro-executor agree on
every guest.

- THE PROOF SIDE: the OWT is replaced by the SHADOW OUTPUT STAGE — a
  2-sequence x 6-component family (the stage-1 pattern; the 17-bit word
  space padded to 18) with the RAM family's own obligation stack per
  sequence (Delta-star x12 + nonempty x12 + bitbind x2, binding the comp
  digits to the LAMW/SW columns) plus the v_t bit-claims DISCHARGED as
  mosaic claims on the new PINNED Emit segment (the shadow's
  comps-to-trace bridge — the RAM family's bridge is the store Router;
  the shadow has none, so the columns carry it), and a deg-7 two-product
  telescope (6 comps + the value table per product) folding the PW/OW
  contribution views to the public out' fold at a verifier-drawn word
  point. NO pending word (every byte is contributed at its emission).
  LAMW/SW are BIT-PINNED by s1 (emit.lampin/swpin) — integral digits are
  the root of the binding argument (fractional placements could otherwise
  mix words across emissions; the bit-pins close it).
- SOUNDNESS: rows 4-13 field units RISE by ~+1,948 of 2^-256 (12 Delta-star
  at 4n = 960, 12 nonempty at (3+2n) = 516, 2 bitbind at (a+n)(d+1) = 532,
  telescope 7n = 140, minus the old OWT's 10n = 200; a=18, n=20) —
  F256-ABSORBED (the stage-1 amendment class; family totals ~7,926 ->
  ~9,874 units, still BELOW the pre-stage-2 9,902 at approx 2^-243.3 on
  the F256 scale).
  TOTAL <= 2^-120.36 UNCHANGED (row 15 untouched). Output binding is
  STRONGER than stage 2: then, a guest could write the window and only
  the exclusion tree stood against XOR-correction; now there is nothing
  guest-addressable to write.
- GEOMETRY: the emit witness (LAMW/SW/CT/CO/OH8A/AW/PW/OW, 255 bits)
  moves to a PINNED Emit segment (alloc 256); HW(64)/OHW(8)/WEX(9) die;
  SW(17)/CT(17) are new. alu 2061 -> 1759; extras +12 shadow comps of
  (t+3). fib content 3,499 -> 3,549 bits/row-equiv; l = log_t+12 HELD at
  every class (geom twin + the engine's own layout, pinned).
- VK: machine_constraint_hash MOVES (s1 row families changed — emit
  exclusion/src-mix/old/wa rows die; the SW chain, bit-pins and the
  re-gated store binds land); every other vk field FROZEN (cm_rom,
  cm_ram0, program_sha256, log_rows_rom, log_words_ram, entry_micro_pc,
  security_bits, flags — asserted field-wise by the battery: the 155 B
  vk differs from rc18 ONLY in its last 32 bytes).
- BYTE EFFECTS: proofs MOVE (the stage reshaped; fresh baseline
  baseline-rc19-shadow.sha); public outputs byte-IDENTICAL for every
  committed guest (the emission semantics never changed).
- GATES: G12 (the four window-overlap crash-hunt guests) and G13 (the
  high-data generator class, 24 draws) join the battery as PERMANENT
  gates; the full G1-G13 battery incl. the chaos corpus and the flag
  sweep is the landing's authority.

## STAGE 3 OHF FETCH RE-SLICE (representation s28, 2026-10-29; the OHF-locked breadth fork collapses; derivation work/prove-rate/representation/09-stage3-ohf-derivation.md, re-derived against the rc20 tree): rows 4-8 shout family +2*lt units, F256-absorbed; rows 12-16 FALL at a_rom >= 11; TOTAL <= 2^-120.36 UNCHANGED

Dated note per the ledger rule (rows monotone DOWN or F256-absorbed with
the total unchanged; the stage-1 amendment class covers the shout
family's rise, exactly as RAM d 3->9 raised rows 4-8).

WHAT CHANGES: the fetch one-hot AUX_OHF=109 (the UNSLICED (u, m:a_rom)
one-hot of pc(u), log_len = log_t + a_rom, 2^a_rom bits/row-equiv —
4,096 at a_rom=12) is replaced by component tables at codes 160+i:
OHF_i(u, m_i) = 1[m_i = chunk i of pc(u)], log_len = log_t + w_i, chunks
as equal as possible (a_rom=13 -> [5,4,4]; pure function of a_rom on
BOTH sides — no vk field carries it). THE THRESHOLD (revision found by
the paired A/B): the fork lives EXACTLY at a_rom >= 10 (content = base +
2^a_rom; at a_rom <= 9 the <= 512-bit one-hot fits the 4,096-cube's
~550-bit slack — l can never be OHF-locked there). At a_rom >= 10:
d_f = OHF_D = 3 comp tables. At a_rom <= 9: d_f = 1 — the single comp IS
the unsliced one-hot, the H124 structure/schedule/transcript are
IDENTICAL to the unsliced tree (nothing moves at fib-class shapes; the
uniform d_f=3 draft cost +22% whole-prove CPU at fib for zero geometric
gain — measured 1.31 -> 4.93 s on the shout stage, reverted by the
threshold).

- THE ALGEBRA: the comp product agrees with the full one-hot at EVERY
  (u, m) vertex — every cube-vertex sum (all the H124 sum-checks
  consume) is unchanged — and per fixed u row the comp mles' product
  EQUALS the full row delta as polynomials in the m vars (each factor
  linear in its own disjoint chunk vars; pinned in both forms by
  ohf_reslice_product_identity_pinned); the product is degree d_f in
  the u vars, hence the u-round degree d_f+2 = 5. H2/H4 keep EXACTLY
  their old summands with the virtual OHF inlined as the comp product;
  H1 SPLITS per comp (each chunk's exactly-one checked DIRECTLY —
  STRONGER than the unsliced product-level H1). The binding argument:
  per-comp exactly-one makes the concat position m*(u) well-defined
  per u; H2 forces MF(m*(u)) = PF(u) = value(pc(u)); MF is injective on
  [0, 2^a_rom) (integer embedding), so m*(u) = pc(u) FORCED and H4
  binds the fetch row to the ROM row at pc(u) exactly as before.
- SOUNDNESS: at a_rom >= 10 (the sliced shapes) H124 Sum d_r at the
  pinned envelope (lt=20, a_rom=15) 105 -> 145 (u-rounds 3 -> d_f+2 = 5;
  m-rounds 3 unchanged; the verifier-derived schedule,
  shout_round_degree_schedules_pinned): +2*lt units of 2^-256 ADDED in
  the shout family (~+42 at e21-class = ~2^-249.1) — MONOTONE UP in the
  family, F256-absorbed (family totals ~9,874 -> ~9,916 at the sliced
  shapes, still below the F256 scale's row-15 headroom; per-arm error
  terms unchanged — each arm keeps a same-language identity at its own
  fresh eq point, the alpha2/alpha4 batch constraint unchanged). At
  a_rom <= 9 the schedule is UNCHANGED (the degenerate single-comp shape
  keeps 3*(lt+la) — pinned). Rows 12-16 (mosaic) FALL with content at
  every a_rom >= 11 shape (the fork collapse). Row 15 UNTOUCHED. TOTAL <=
  2^-120.36 UNCHANGED.
- GEOMETRY (geom.py twin, ram9-tape2, rc20 base): a_rom <= 9
  (fib + the small-ELF corpus) UNCHANGED — content 3,549, l = log_t+12,
  proof bytes byte-class-identical (the aux code 109 -> 160 rides the
  wire's extras list only). The sliced shapes: a_rom=11: 5,533 -> 3,533,
  l log_t+13 -> log_t+12; a_rom=12: 7,581 -> 3,541 (+13 -> +12); a_rom=13:
  11,677 -> 3,557 (+14 -> +12); a_rom=15: 36,253 -> 3,589 (+16 -> +12).
  At keccak-class a_rom=13/e21 the packed g quarters (~-4.0 GiB of
  committed bits); at a_rom=12, ~-2.0 GiB.
- VK: BYTE-IDENTICAL. machine_constraint_hash(a_rom) sees neither the
  aux list nor log_t (protocol3.rs); the re-slice moves a_rom NOT and
  the mats NOT; the verifier derives the comp decomposition from
  vk.log_rows_rom via ohf_chunks. No new vk field.
- OUTPUT BINDING: untouched (the shout stage is fetch/ROM-side; the
  shadow output stage, its telescope and every emit column are not on
  this path — the full tamper matrix + tfmax + forge/malleability +
  chaos corpus + fuzz classes re-prove it).
- PROVER TRANSIENT: d_f sparse supports (t entries each) replace one
  (+2*8t bytes); the shout u-round folds touch 3 comps (3t work/round)
  — a mid-single-digit-share stage (disclosed; the rungs measure it).
- PROOFS MOVE (H124 reshaped: 6 -> 10 products, 18 -> 38 factor
  finals, u-round degree 3 -> 5; shout SC count stays 4; proof
  sections stay 9). Cross-version: rc19-era proofs are REJECTED by the
  HEAD verifier (the H124 schedule/finals shape).

## RS-2 TWIST FAMILY BATCH (representation s28, 2026-10-29; stage 3 of the migration plan, 03 §STAGE 3; the parked WIP 00e3860 landed on rc20; derivation page work/prove-rate/representation/07-stage3-plan.md §1, re-derived against the rc20 tree): rows 4-8 MONOTONE DOWN ~3,428 units; every affected row DOWN or FLAT; the shadow family stays as rc19 landed it

Dated note per the ledger rule (rows monotone DOWN; the stage-1/2
amendments stand as recorded — nothing here rises).

WHAT CHANGES: the per-family twist sum-checks are ALPHA-BATCHED (the
round-slim audit's designed RS-2 move, executed post-stage-2). Per RAM
family (a=27, d=9, p=1) the 43 sum-checks become 7: I2, I3 stay per-arm
(THE CHAIN: each I1's evaluation point IS the I2[k]/I3 terminal and the
I1 arms share one polynomial with per-arm claims vs_k + m0_k — a shared
terminal would force those claims equal, so the I2/I3 terminals cannot
merge); ONE I1 batch (p+1 arms, each arm's eq at its own r_k — the RS-3
H124 "own fresh eq point" pattern; the write-sequence component/IncW
folds are shared); ONE ∆⋆ batch per sequence (d arms at ONE shared ρ —
each arm's identity Σ_j eq(ρ,j)·[Â(r_c,j)³ + C_c·Â(r'_c,j)] = 0 is
pointwise-zero in j on honest witnesses, so it holds for EVERY ρ; the
Frobenius relation eq(r,u)³ = C(r)·eq(r',u) is per-arm and ρ-free); ONE
nonempty batch per sequence (d arms, shared ρ, claim Σα_c); ONE bitbind
batch (p+1 arms, each arm's own ρ_cycle/γ/bits drawn first, exactly the
per-sequence order). The regs family batches the same way (22 -> 7).

- SOUNDNESS: every arm keeps EXACTLY its old summand; deviations δ_arm
  are fixed before the α draws, and acceptance requires Σ α_arm·δ_arm = 0
  — one linear constraint on fresh independent F256 challenges:
  <= 2^-256 (Schwartz-Zippel; the RS-3 argument verbatim). The batched
  sum-check's own error is Sum_r max_arm d_r(arm)/|K| (arms are ADDED;
  the per-round degree of a sum is the max) — termwise <= the old
  per-arm terms it replaces.
- ROWS 4-8 EXACT (in-tree authority rs2_stage_units_pinned — Sum d_r on
  the SAME structure instances the verifier enforces; the stage-1 note's
  5,114 is the before): RAM family I2 490 + I3 490 + i1b 490 + ∆⋆ 2×80
  + nonempty 2×43 + bitbind-batch 470 = 2,186 (was 5,114; the I1 batch
  980 -> 490, ∆⋆ 1,440 -> 160, nonempty 774 -> 86, bitbind 940 -> 470,
  I2/I3 unchanged — the chain). Regs family 966 -> 466 (I2×2+I3 216
  unchanged, i1b 216 -> 72, ∆⋆ 240 -> 80, nonempty 138 -> 46, bitbind
  156 -> 52).
- ROWS 4-13 FIELD TOTAL, RE-DERIVED AGAINST rc20 (the parked WIP's
  "~7,926 -> ~4,498" was the rc18 tree): rc19's shadow window raised the
  family to ~9,874 (+1,948) and the OHF re-slice added ~+40 (the shout
  u-round 3 -> 5 at the n=20 basis) -> ~9,914; RS-2 removes the SAME
  ~3,428 (RAM 2,928 + regs 500) -> ~6,486 units of 2^-256 (~2^-243.3 at
  the F256 scale) — MONOTONE DOWN, below the pre-stage-2 9,902. The
  SHADOW OUTPUT STAGE's own family (2 seqs x [6 ∆⋆ + 6 nonempty] + 2
  bitbind, the rc19 landing) is UNTOUCHED by this rung (its drivers are
  the stage-local onehot_prove_at/nonempty_prove_at/sparse_bitbind, not
  the twist_stage family) — its ~1,948 units stand as the rc19 note
  recorded them; batching it with the same B2/B3 patterns is the named
  next rung (07 §1.1's shapes apply verbatim). Rows 1-3 (VS), 6/9/10/11,
  15: FLAT. Rows 12-16: FLAT (l unchanged — the aux geometry is
  untouched). TOTAL <= 2^-120.36 UNCHANGED (the binding row 15 is
  untouched). The F128 return stays blocked (~6,486 + shadow ~1,948 =
  ~8,434-class units vs the 256-unit bar; the M6 recount rides this
  note).
- WALK ACCOUNTING: the batched drivers hold the per-arm folded T-vectors
  simultaneously (2d+1 at ∆⋆, d+1 at nonempty ≈ 1.2/0.6 GiB transient at
  T=2^22 — replacing the sequential ~4-vector pattern, ~+0.9 GiB at the
  twist stage, DISCLOSED; the e21/e22 peaks sit in the Ligerito open leg
  ~3-4 GiB above it, so the PEAK is projected unchanged — the rungs
  measure it). Point-work per arm is conserved; the per-SC round
  overheads, the shared eq folds (∆⋆/nonempty) and the shared comp/IncW
  product folds (I1 batch's j-rounds) are the CPU win.
- Byte effects: proofs MOVE (43 -> 7 sum-checks per RAM family, fresh
  transcript order, α draws; the oh/ne/i1/bb round-message sets collapse)
  — fresh baseline benches/byteid/baseline-stage3.sha (the final stage-3
  HEAD; every battery run re-diffs against rc20 live via G3); vk and public
  byte-IDENTICAL (no R1CS matrix change, no ROM change — battery-classified
  and ASSERTED; the stage-1 finding that machine_config_hash carries
  exactly SHA256(s1.mats ++ s2.mats) is why). Cross-version rejection:
  rc20-era proofs fail the HEAD verifier's structure checks (arm counts).

## STAGE-3 FOLLOWUPS: THE SHADOW B2/B3/B4 BATCH + THE KECCAK COMP-EVALUATION FIX (representation s29, 2026-10-29; derivation work/prove-rate/representation/12-followups-derivation.md): rows 4-13 MONOTONE DOWN ~1,496 units; the shout rows FLAT; TOTAL <= 2^-120.36 UNCHANGED

Dated note per the ledger rule (rows monotone DOWN; the stage-1/2/3
amendments stand — nothing here rises).

WHAT CHANGES (rung B, the named follow-up): the rc19 shadow output
stage's own family — 2 sequences x SH_D=6 comps x [∆⋆ + nonempty] + 2
bitbind = 26 sum-checks — batches onto the landed RS-2 drivers verbatim
(07-stage3-plan §1.1's shapes): per sequence ONE ∆⋆ batch (6 arms, ONE
shared ρ, fresh α_c after the arm params; each arm's identity is
pointwise-zero in j, the Frobenius relation per-arm and ρ-free) + ONE
nonempty batch (6 arms, shared ρ, claim Σα_c); ONE bitbind batch for
the family (2 arms, each arm's ρ_cycle/bits/γ drawn first, then the
αs, then a single (a+n)-round walk). The telescope, the v_t/PW/OW
ALU-column discharges, the aux codes and the claim COUNTS are
UNCHANGED (per-comp claims re-pointed at the batch terminals).

- SOUNDNESS: the RS-2 §1.2 argument verbatim — every arm keeps exactly
  its old summand; deviations are fixed before the α draws; acceptance
  requires Σ α_arm δ_arm = 0, one linear constraint on fresh
  independent F256 challenges: <= 2^-256 (Schwartz-Zippel). The batched
  sum-check's own error is Sum_r max_arm d_r/|K| — termwise <= the
  per-arm terms it replaces. The uniform SH_W=3 chunk geometry and the
  byte-granular placement semantics (the width ruling) are untouched.
- ROWS 4-8/9-13 EXACT (in-tree authority shadow_family_units_pinned —
  Sum d_r on the SAME verifier instances): the shadow family 2,148 ->
  652 at n=20 (∆⋆ 960 -> 2x4n = 160; nonempty 516 -> 2x(w+2n) = 86;
  bitbind 532 -> ONE (a+n)(d+1) = 266; telescope 140 FLAT). Rows 4-13
  ~6,486 -> ~4,990 units of 2^-256 (~2^-241.9 at the F256 scale) —
  MONOTONE DOWN. Rows 1-3/6/9-11/15 FLAT; rows 12-16 FLAT (no committed
  geometry move). TOTAL <= 2^-120.36 UNCHANGED (row 15 untouched). The
  F128 return stays blocked (~4,990 vs the 256-unit bar).
- RUNG A (the keccak comp-evaluation fix, the rc21 disclosed cost): the
  H124 walk's comp factors evaluate PC-DIRECT (CFactor::Comp1H: the
  unbound table reads pc_bits in O(w_i) per entry; folded rounds probe
  a per-round scatter index instead of binary-searching the folded
  supports) and the engine gains the EXACT char-2 zero-skip (a product
  whose summand is independent of some unbound var contributes 0 — its
  H1-arm sweeps bought zeros) plus the sweep's own-index split and a
  killer-first eval order. VALUE-NEUTRAL everywhere: vk, publics AND
  proofs BYTE-IDENTICAL to rc21 (pinned by the A-isolation byteid run,
  17/17) — no soundness row moves; the shout schedule pin stands.
- BYTE EFFECTS (B): proofs MOVE (26 -> 6 SCs per shadow family, fresh
  transcript order, α draws) — fresh baseline; vk and publics
  BYTE-IDENTICAL (no R1CS matrix change, no aux geometry change —
  battery-classified and ASSERTED). Cross-version: rc21-era proofs
  REJECT at HEAD (the shadow section's structure changed).
- GATES: the full battery incl. G10-G14 (chaos, flag sweep,
  window-overlap, high-data, fuzz) at the final HEAD; the shadow
  roundtrip+tamper pin and shadow_family_units_pinned join G4.
