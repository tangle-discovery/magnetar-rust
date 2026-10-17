# Soundness ledger — Magnetar-rust

Target: 120 bits of provable security (knowledge error of the full non-interactive
argument ≤ 2^-120 in the QROM, Fiat–Shamir via SHA-256). Every row below must cite
the reduction (paper section), its rounds, its per-round degree, the field/ring it
runs over, and its knowledge error. The declared `security_bits` in magnetar.json
equals the achieved total; if < 120, say so there and here.

## Reduction table (fill as implemented)

| # | Reduction | Field | Rounds (at T=2^20 virt) | Max deg | Error | Paper ref |
|---|-----------|-------|--------------------------|---------|-------|-----------|
| 1 | Virtual Spartan: outer sum-check (bin) | K=GF(2^128) | log q + log m | 3 | | §5.3, Constr. 2 |
| 2 | Virtual Spartan: outer sum-check (fld) | K | log q + log m | 3 | | §5.3 |
| 3 | Virtual Spartan: batched inner sum-check | K | log m | 2 | | §5.3 |
| 4 | BinaryTwist registers (p=2) identities | K=GF(2^128) | (p+2)·(a+n) = 75 (a=5,d=1) | 3 | (470 + 3·(4n+3w+2(w+n)))/\|K\| ≈ 2^-102.9 (see notes) | §4.4, Lemma 2.2; docs/MMEM.md §2 |
| 5 | BinaryTwist RAM (p=1) identities | K | (p+2)·(a+n) = 132 (a=24,d=4) | 6 | ≈ 1.6·2^10/\|K\| + rows 7–8 | §4.4; docs/MMEM.md §2.2 |
| 6 | BinaryTwist output tape (p=0) | K | a_t+n+3 + (a_t+n) ≈ 60 (a_t=17,d=2) | 3 | ≈ 2^6·6/\|K\|; final-memory binding exact (verifier folds M̂_final; append-only disjoint lanes ⇒ XOR = concatenation) | §4.4 (adaptation); docs/MMEM.md §2.3 |
| 7 | One-hotness refined ∆⋆ (×instances) | K | n = 20 per component | 4 | (4n + 3w)/\|K\| per component | §4.4, ∆⋆; Frobenius + eq³=C·eq(r′,·) identities tested |
| 8 | Address virtualization (×instances) | K | a + n (RAM only, d>1) | 5 | (2a + (d+1)n)/\|K\| | §4.4; skipped for d=1 (regs) |
| 9 | BinaryRouter shifts | K | 21 + n = 41 | 4 | (17·2 + 4n)/\|K\| = 114/\|K\| | §5.4, Lemma 4; Rsh sparse support verified |
| 10 | BinaryRouter sub-word stores | K | 12 + n = 32 | 6 | (9·2 + 3·4 + 6n)/\|K\| = 150/\|K\| | §5.4; explicit-a eq-binding form (docs/MMEM.md §4.2) |
| 11 | BinaryShout bytecode | K | (d+1)=5 point-instances × (a+n)=36 | 5 | 5·36·5/\|K\| = 900/\|K\| | §4.4, Lemma 2.1; α0 forces exact-one with ∆⋆ |
| 12 | MosaicPCS batch | K | ℓ (G width) | 2 | | §5.2 |
| 13 | Ring switching | K→packed | ~7 | 2 | | [2024/504] |
| 14 | Ligerito evaluation argument | K | see pcs | — | | [2025/1187] |
| 15 | Ligerito proximity/binding (queries) | — | — | — | | [2025/1187] |
| 16 | Fiat–Shamir (QROM) multiplier | — | — | — | | standard |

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
  selectors, store-width selector).
- Rows 4–11 are implemented and property-tested in crates/mmem on stub field /
  sum-check engines (swap at sync); M2 sweep: T = 2^8..2^12 round-trips with
  bit-flip tamper rejection on every aux vector.

Total ε_stat = Σ rows 1–13. Overall = ε_stat + ε_PCS (rows 14–15) + FS loss.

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
