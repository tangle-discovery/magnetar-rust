# Open blockers (referee ledger)

```json
[
  {
    "id": "hidden-stage-verdict",
    "state": "open",
    "detail": "The hidden stage-6 verdict has not been delivered on any tag rc115..rc125 (public stages 15/15 green throughout). rc123+ are the tags with zero declared gaps on required claims: the disclosed output-length crash fixed (rc115) and the ceiling closed by the EQM redesign (rc123; 64KiB@2^18 green, 456 s). The decisive hidden verdict is awaited."
  },
  {
    "id": "operator-host-halt",
    "state": "active",
    "detail": "Storage-owner direction 2026-10-22T22:42Z stopped all builds/tests/proves on this host (acknowledged + executed; artifacts preserved). The 2^22 ladder rung and the keccak/stream-copy 2^21 shapes are UNMEASURED (not blocked by design) — the committed resume point (DIET#10 + projections) is in work/scale-memory-s15. Executable checks resume through the maintained admission/gate path only."
  },
  {
    "id": "cr-only-merkle-framing",
    "state": "declared-gap",
    "detail": "gaps.json entry (claims: outside-soundness-review, non-required, anchor proposed). The declared ROM/QROM framing carries 120+ bits (10-level union 2^-120.36); the strictly weaker CR-only framing would not at multi-level corners. Unchanged from the prior lineage."
  },
  {
    "id": "paper-scale-prover-memory",
    "state": "declared-gap",
    "detail": "gaps.json entry (claims: rate-table3, proof-verify-table2, rate-opt-table8 — all non-required, anchor proposed). Standing: fib true-trace ladder GREEN through 2^21 (2,341 s/13.98 GiB/1,013,796 B — proof +5.9% per doubling, the polylog signature); 2^22 unmeasured at the halt."
  },
  {
    "id": "check-dispute-c309bb08b9af",
    "state": "open-with-referee",
    "detail": "vs:outer per-doubling clause reading only (the prior run's dispute). vs:outer itself fixed: 84.9 s -> 4.48 s at T=2^16, 1.92x/doubling."
  }
]
```
