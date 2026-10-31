```json
[
  {
    "id": "cr-only-merkle-framing",
    "claims": [
      "outside-soundness-review"
    ],
    "evidence": "docs/SOUNDNESS.md row 15 and crates/mpcs/src/params.rs derive the full-proof 120-bit bound with the Merkle-binding step in the declared ROM/QROM framing (union over digest equations <= 2^-244.7; ledger target is knowledge error <= 2^-120 in the QROM, Fiat-Shamir via SHA-256). Under that declared model the row-15 union at the envelope corner is 9*((1+rho)/2)^149 = 2^-120.48 and the deployed worst shape is 2^-120.70, both clearing 2^-120. The strictly weaker CR-only framing ((opened rows)*2^-128) would give ~455*2^-128 = 2^-119.82 for multi-level proofs and clear 2^-120 only for single-partial-level proofs (fibonacci 169*2^-128 = 2^-120.58).  ENVELOPE EXTENSION (s9, 2026-10-21, docs/SOUNDNESS.md): the window is now n<=36 (R<=3 admitted at 34..=36, frozen R<=2 below); the row-15 union at the extended corner is 10*((1+rho)/2)^149 = 200.9*2^-128 = 2^-120.36 (still clearing 2^-120 with 0.36 bits of margin, S=149/rate 1/8 unchanged); the digest-equation union recomputed exactly is 149*(102+69+69) = 35,760 draws = 2^-240.9 (the earlier 2^-244.7 exponent was an arithmetic slip, same conclusion); under the CR-only framing the widened multi-level union at the corner is ~124k opened rows = 2^-111.1 \u2014 the declared gap GROWS with the extension; the ROM/QROM framing (the ledger's declared model) carries the claim unchanged. The framing choice is exactly what an outside soundness reviewer weighs, so it is declared here against outside-soundness-review (non-required, anchor proposed); the computed security-bits claim is parameter-level (S=149, rate=1/8 -> 123.68 bits/level by the section 6.1 unique-decoding bound) and unaffected."
  },
  {
    "id": "paper-scale-prover-memory",
    "claims": [
      "rate-table3",
      "proof-verify-table2",
      "rate-opt-table8"
    ],
    "evidence": "UPDATED 2026-10-27 at rc12: THE 2^22 RUNG IS GREEN IN-BAND (the previously-open item): fibonacci-scale 2^22 true-trace 1,113.3 s / 13.925 GiB / 1,025,124 B / 50 ms verify (gate 1793093178) \u2014 was three in-band timeouts at rc5-class code; keccak-f1600 2^21 12.930 GiB (the 16 GiB class bar crossed with 3.1 GiB margin, gate 1793092385); fib 2^21 1,055.6 s / 13.77 GiB; stream-copy 2^21 1,289.2 s / 13.78 GiB. The memory program is complete through DIET#19 (all byte-identical; batteries green). What this gap still names is now only the ANCHOR-PROVISIONALITY of the Table-2/3/8 claims: the reference machine is undecided (commission: 'a number measured on a reference machine is provisional until Drew names that machine'), and our rates at the largest green rungs (1,046-2,082 cyc/s) remain 3,600-6,900x below the paper's anchors with the structural program on record (content-parity complete at 6,944 bits/row-equiv; kernel-parity K5 landed at rc11; round-count slimming unowned). Honest model finding (recorded, ledger-handed-off): the paper's ~6 GiB RSS at 2^22 is NOT reachable in the current representation (packed table g ~4.29 GiB at 2^21-row-equiv + digest tree ~2 GiB + one 12n scratch floor the open leg near 11-12 GiB at e22); going lower needs a witness/commitment representation change (root-level scope). Proof bytes flat in T (+2-7% per doubling) \u2014 succinctness never in question. Historical record: rc103-era every-2^20+-OOM (superseded 2026-10-26); rc10-era 2^22-three-timeouts (superseded this entry)."
  },
  {
    "id": "external-reference-evidence",
    "claims": [
      "reference-evm",
      "reference-rv64i",
      "reference-second-zkvm"
    ],
    "evidence": "Official QEMU10.0.13 evidence175921e now covers15 unchanged ELFs/105 rows plus55 generated programs/385 rows, with6 invalid-report canaries rejected. Root independently repeated all cases with3 new random seeds plus4 boundary seeds; docs/sources/reference-rv64i-root/receipt.json binds all hashes. Frozen local Python referee fails91/105; corrected owned artifact matches QEMU/models. Shared referee left unchanged. Private check interpreter agreement and claims-auditor acceptance remain UNKNOWN; real-EVM and second-zkVM evidence remain pending."
  },
  {
    "id": "cycle-budget-binding",
    "claims": [
      "rv64i-harvard",
      "succinct-verifier"
    ],
    "evidence": "Current 9a945f6 crates/mprove/src/c3.rs prove_c3 calls adaptive protocol3::run_guest_with_end with floor semantics; crates/mprove/src/bin/magnetar-verify.rs ignores requested --cycles for C3 beyond positivity. Commission requires halt within N and verification at that count. Root rvrun zero-seed keccak-f1600 reports 7038 retired instructions. Binding audit assigned to verify-growth; inherited floor disclosure is not treated as a resolution of this contract mismatch."
  },
  {
    "id": "active-field-ledger-mismatch",
    "claims": [
      "security-bits",
      "twist-registers",
      "twist-ram",
      "router-shifts",
      "router-subword-stores",
      "shout-bytecode"
    ],
    "evidence": "Active reg/RAM/scan/state/router arithmetic/challenges are F128; tape/Shout F256 sums retain F128 weighting/gamma. Existing conservative F128 rows alone4866/2^128 certify only115.751bits conditionally, not actual security or a full proof bound. Proof-size team owns actual F256 field/point/codec lift and exact byte accounting."
  },
  {
    "id": "virtual-segment-discharge",
    "claims": [
      "virtual-spartan",
      "mosaic-pcs"
    ],
    "evidence": "Algebra source audit finds all real witness segment subcubes committed and VS claims mapped to PCS, with memory checks using fresh priors. The required construction does not commit virtual segments; descriptive consumer labels do not establish that reduction."
  },
  {
    "id": "shout-one-hotness-refinement",
    "claims": [
      "shout-bytecode"
    ],
    "evidence": "Source H1 Boolean square-sum alone admits odd-weight bit rows. Sufficiency of H2/H4 and the complete source one-hotness refinement needs independent proof or repair; do not treat H1 alone as exact-one."
  },
  {
    "id": "noninteractive-soundness-loss",
    "claims": [
      "security-bits",
      "fiat-shamir-standard-hash"
    ],
    "evidence": "Historical SOUNDNESS.md350-360 multiplies rows1-15 byN_ch, later D6/extended notes exempt query/binding row15 using unnamed additive QROM treatment. Exact theorem/adversary regime and all loss terms remain unestablished; parameter arithmetic alone is not an end-to-end certificate."
  },
  {
    "id": "check-dispute-c309bb08b9af",
    "claims": [],
    "evidence": "Inherited referee dispute remains open; two doublings must not be treated as one. No ruling received."
  },
  {
    "id": "outside-check-verdict",
    "claims": [],
    "evidence": "No SOLVED result has been received for run j."
  },
  {
    "id": "reader-acceptance",
    "claims": [],
    "evidence": "Three cold readers pending and render metrics unknown because Chromium is unavailable."
  }
]
```
