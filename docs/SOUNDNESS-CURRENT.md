# Current soundness gate — 20261031f

This account supersedes blanket security statements in the historical SOUNDNESS.md ledger. Target120 bits is unchanged. A complete end-to-end bound for the inherited9a945f6 implementation is **not established**. The development selfcheck and honest proofs pass, but mandatory theorem premises fail.

| Seam | Observed source / executed evidence | Required repair |
|---|---|---|
| Commitment order | c3.rs invokes VS before pcs.rs constructs/absorbs cm_G; independently corroborated by Route A and PCS audits | One deterministic witness commitment plus full public statement before every reduction challenge |
| Spartan FS binding | ChallengeSource has no absorb methods; outer/inner polynomials and six terminals are unbound before draws | Canonical, length/domain-separated absorption before each dependent challenge, including compact tape/Shout drivers |
| Executed reduction falsifier | Root independently reruns the algebra audit constructing 0*0=1 after9ecd492 and reports UNSAT_VIRTUAL_SPARTAN_ACCEPTED=true; root independent full-CLI coordinated65-byte mutation also accepted with honest public output | Independent falsifier rerun must reject after repair; ordinary one-byte flips do not cover the defect |
| Actual challenge fields | Active reg/RAM/scan/state/router paths use F128; tape/Shout SC arithmetic is F256 but weighting points/gamma include F128 | Lift every claimed F256 reduction, point, weighting test and codec to existing shared F256; rederive exact errors |
| Virtual segments | All real segment subcubes are committed and memory checks use fresh priors; advertised no-commitment virtual discharge not established | Implement source-faithful virtual consumers and authenticate their claims without committing virtual segments |
| Execution chain | Cross-step rows are excluded; halted/retired final XOR is not by itself adjacent-cycle state equality | Derive and enforce every required StateOut_j=StateIn_(j+1) link, keeping entry/final binding |
| Shout one-hotness | H1 Boolean square-sum can admit odd-weight rows; sufficiency of remaining checks under source refinement unproved | Independent multi-hot falsifier and exact one-hotness derivation/repair |
| Public cycle budget | C3 verifier ignores positive --cycles beyond parsing, prover adaptively extends | Resolve strict requested budget and real guest costs with current commission; no silent floor substitution |
| PCS envelope (operational bug repaired9ecd492) | Separate unbiased U64 index draw prevents2^32/2^33 truncation; existing small streams unchanged; malformed-proof rejection tested at every n6..36 | Wide-query replay/uniqueness/order and honest small round-trips pass; honest huge proofs remain unmeasured, other PCS theorem premises remain open |
| QROM loss | Historical ledger exempts query/binding term from multiplier using an unnamed additive treatment | Name/apply exact theorem, adversary/query regime and all loss terms; arithmetic alone does not certify it |

Parameter-only unique-decoding query arithmetic remains:
S149,rho1/8 ->123.681174785095 bits/partial level; ten-level union ->120.359246690208 bits.
The conservative existing F128 memory/router/state charges alone sum4866/2^128, yielding115.751-bit **bound**, not a statement of actual attack complexity. Other weighting tests, failed transcript premises and QROM loss are not included. These numbers must never be reported as a full proof certificate. Raising queries cannot fix a missing binding or smaller challenge field.

The manifest temporarily declares security_bits=0 to state that no nontrivial full-system bound has been established in this audit. security_bits_target=120 and actual S149/rate1/8 are retained. The preexisting VK120 field is a legacy format constant enforced by parser code, not new soundness evidence. It will not be used to certify the repaired system. No bar or checker is relaxed.

Ownership: prover-rate repairs early cm_G/complete prefix in c3.rs/pcs.rs; verify-growth repairs Spartan/compact transcript binding and budget audit; proof-size repairs active memory/router/state/Shout F256 wiring and codecs with exact before/after bytes. Root integrates, independently falsifies, audits the remaining virtual/continuity/one-hotness/QROM seams and updates the complete ledger. No performance change is eligible for promotion while required seams are open.

Frozen diagnostic2^20 profile remains useful:625.462636s CLI wall,2705.859327CPU s,6215484KiB lifetime peak,912812B proof on i9-9900K/8CPU quota/Rust1.90.0. PaddedT1048576,retired732652. VS203.222s and tape148.912s dominate this workload. Stage CPU/RSS are external samples with stated uncertainty, not exact in-process counters or continuous per-stage peaks. The profile is not a faithful120-bit benchmark. See the source-bound Knowledge work/prover-rate/stage-profile.md and underlying artifacts.


Root1de9f93 adds a shared-F256 adjacent-state argument with conditional algebraic error(3logT+ceil(log2width))/2^256 and exact64+96logT-byte encoding. Targeted tests and release build pass. It is not integrated into C3 or discharged by the early common commitment yet; execution-chain blocker remains open.
