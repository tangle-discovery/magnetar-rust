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
| 4 | BinaryTwist registers (p=2) identities | K | ~log T + log K_mem | 3 | | §4.4, Lemma 2.2 |
| 5 | BinaryTwist RAM (p=1) identities | K | ~log T + log K_mem + log L | 3 | | §4.4 |
| 6 | BinaryTwist output tape (p=0) | K | ~log T + log K_tape | 3 | | §4.4 (adaptation) |
| 7 | One-hotness refined check (×instances) | K | log T | 3 | | §4.4, ∆⋆ |
| 8 | Address virtualization (×instances) | K | d·log K_mem/d | 2 | | §4.4 |
| 9 | BinaryRouter shifts | K | log T + const | 4 | | §5.4, Lemma 4 |
| 10 | BinaryRouter sub-word stores | K | log T + const | 4 | | §5.4 |
| 11 | BinaryShout bytecode | K | log T + log K_rom | 3 | | §4.4, Lemma 2.1 |
| 12 | MosaicPCS batch | K | ℓ (G width) | 2 | | §5.2 |
| 13 | Ring switching | K→packed | ~7 | 2 | | [2024/504] |
| 14 | Ligerito evaluation argument | K | see pcs | — | | [2025/1187] |
| 15 | Ligerito proximity/binding (queries) | — | — | — | | [2025/1187] |
| 16 | Fiat–Shamir (QROM) multiplier | — | — | — | | standard |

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
