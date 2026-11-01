```json
{
  "rc": 5,
  "label": "milestone",
  "summary": "Integrate one joint PCS evaluation, exact tape selector/run contractions and packed Spartan matrix construction. Root confirms byte-identical full957404B e16 proofs across macro changes; matched tape CPU15.74->0.57s. Faithful Keccak improved5135->4759 instructions. Complete security and correctness acceptance remain open.",
  "checks": [
    {
      "id": "handoff",
      "pass": false,
      "evidence": "Latest outside rc4 fails Keccak4096; current4759 guest still663 over ceiling and Merkle guest also over. Root exact integrated source2b2a9087 passes588release workspace tests,0fail,2ignored plus fresh release/selfcheck14/binding/FIPS34 controls. Fixed e16 profile53.913059wall/99.347700CPU/1592208KiBRSS/957404B; paper-scale2^20 on this source remains pending with sole prover-team owner, field multiplication counts pending. Full-system120bits, virtual discharge, multi-oracle extraction, RAM ABI and ECALL third-read obligations remain open; development tests are not outside acceptance."
    }
  ],
  "refereeOpenBlockers": [
    "cr-only-merkle-framing",
    "paper-scale-prover-memory",
    "external-reference-evidence",
    "cycle-budget-binding",
    "active-field-ledger-mismatch",
    "virtual-segment-discharge",
    "shout-one-hotness-refinement",
    "noninteractive-soundness-loss",
    "single-evaluation-argument",
    "terminal-oracle-binding",
    "check-dispute-c309bb08b9af",
    "outside-success-check-unaccepted",
    "reader-acceptance",
    "runtime-team-recovery",
    "ram-address-projection",
    "ecall-a1-register-binding"
  ],
  "staffing": {
    "activeTeams": [
      "prover-rate",
      "proof-size",
      "verify-growth"
    ],
    "lastObservedWorkingDescendants": {
      "prover-rate": 3,
      "proof-size": 3,
      "verify-growth": 3
    },
    "specialists": {
      "RAM": "s7 retained-session continuation active; physical binding not yet recorded",
      "noninteractive": "s6 bound sandbox-6f06010f5ccb; completed settlement pending, not counted active"
    },
    "actualLiveBoxCount": null,
    "knownDirectResearchSandboxIds": [
      "sandbox-4eba4ad280cd",
      "sandbox-eb89de8bcbcb",
      "sandbox-842a85c41f5b",
      "sandbox-f445521deaac"
    ],
    "physicalCaveat": "Actor counts and driver admission states are not actual live-box counts. Total remains unknown; runtime-team-recovery stays open."
  },
  "publication": "Git branch/ref is the durable record while store owner fixes Knowledge defect per operator151. No bulk retry. This candidate page awaits canonical publication once the store clears."
}
```
