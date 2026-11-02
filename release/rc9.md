```json
{
  "rc": 9,
  "label": "pilot",
  "summary": "Run 20261102a pilot. Code commit 3bc93b91fd0d; the immutable git refs refs/disco/magnetar-rust-sandbox-20261102a/rc/1 and rc/9 point at 29e4ba3b1a88, which adds only release/rc9.md and the refreshed blocker list to that code. Restores the disclosed --cycles floor regime of the lineage that passed the check (22a rc13, rc14 record): the prover proves an execution that overruns the request at its halting power of two with the request transcript-bound, the verifier accepts only at that request and reports the overrun; keccak-f1600 (4,712 retired) and sha256-merkle-path (32,653) now prove at the 4,096 request. scripts/check-all-guests.sh: 15/15 guests pass preprocess (155-byte key), prove, jailed verify, four byte flips, changed output, changed request and cross key rejected, output equal to the independent Python reference; 86 s total prove wall on the 8-core i7-8700 root sandbox; proof bytes 483,284 to 1,191,724; verify 43 to 74 ms. Full workspace suite 595 passed, 0 failed, 2 ignored; scripts/selfcheck.sh 14/14 with proof growth 1.0x from 2^12 to 2^14 and verify 92 ms to 91 ms from 2^12 to 2^20 on fibonacci. CHECK-DISPUTE.md files the instruction-floor dispute on the ABI line; the earlier vs:outer dispute is preserved at docs/disputes/. gaps.json drops cycle-budget-binding; every other declared gap stands, established full-system security stays 0 bits (target 120; 123.68 bits per PCS level at 149 queries, rate 1/8). No construction, parameter or kernel change; core-us per cycle is unchanged from 45f0856 by construction (same code path for in-request guests). Teams: communicator s0, proof-size s1, verify-growth s2, prover-rate s3 admitted; security-derivation s4 queued.",
  "checks": [
    {
      "id": "handoff",
      "pass": false,
      "evidence": "Outside verdict on this candidate pending. Public self-check passes 15/15 (docs/cycles-floor.md, bench-results receipt page artifacts/root-20261102a/floor-regime-4096/check-all-guests.json). Declared gaps on required claims (virtual-segment-discharge, single-evaluation-argument, terminal-oracle-binding, noninteractive-soundness-loss, active-field-ledger-mismatch, shout-one-hotness-refinement, external-reference-evidence, ram-address-projection, ecall-a1-register-binding, memory-address-trace-binding, architectural-fault-constraints) keep SOLVED out of reach until the teams close them; the reader page is being rewritten by the communicator."
    }
  ],
  "refereeOpenBlockers": [
    "cr-only-merkle-framing",
    "paper-scale-prover-memory",
    "external-reference-evidence",
    "active-field-ledger-mismatch",
    "virtual-segment-discharge",
    "shout-one-hotness-refinement",
    "noninteractive-soundness-loss",
    "single-evaluation-argument",
    "terminal-oracle-binding",
    "check-dispute-c309bb08b9af",
    "outside-success-check-unaccepted",
    "runtime-team-census",
    "memory-address-trace-binding",
    "architectural-fault-constraints",
    "check-dispute-cycles-floor"
  ]
}
```
