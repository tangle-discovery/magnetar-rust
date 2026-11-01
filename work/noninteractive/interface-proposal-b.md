---
kind: evidence
---
# Root interface proposal B

Integrate only after root's native checks. Current source and parameters remain
unchanged. The reviewable patch is
[counter-cap.patch](../../artifacts/noninteractive-b/counter-cap.patch).

| Property | Before | Proposed |
|---|---|---|
| Counter | wrapping u32 | checked u32 increment |
| Challenge frames | same SHA256 tags, state and u32 counter | identical before exhaustion |
| Maximum successful draws | no enforced finite cap; frames can repeat after wrap |2^32-1hashes, counting rejection and duplicate attempts |
| Exhaustion | counter returns0 | panic before hashing counterMAX; release aborts |
| Proof/VK codec and bytes | existing | zero format or byte change before exhaustion |
| Hash-chain state updates | prover-message absorption only | unchanged |
| Runtime cost | wrapping increment | checked increment and overflow branch; no extra hash or field operation |
| Measured performance delta | UNKNOWN | UNKNOWN; ordinary exact codec controls pass |

The infallible challenge API already asserts invalid ranges. This proposal
uses the same fail-closed style. An error-returning API would require changes
through every consumer and is a separate design decision. Exhaustion handling
has a finite resource cost and supplies no adversary query cap.

`check-counter-proposal.py` applies the one-line change temporarily, runs16
native release transcript controls, runs the same boundary ruler on the
inherited wrapping implementation (two controls fail), and restores the exact
original source bytes in a finally block. The candidate preserves all13
inherited exact-framing and rejection tests. The receipt binds before/after
source digests and logs. This closes only the finite no-reuse interface hole.

No stronger hash chain or digest-width change is proposed without a completed
compiler mapping and explicit adversary regime. In particular, adding challenge
absorption alone would not prove the required extraction theorem. SHA256's
finite quantum collision/extraction loss must stay in the chosen theorem's
ledger. Do not infer an unbounded hash assumption or Q from honest draw counts.

The more consequential constructive interface contract is upstream provenance:
all G/ROM/RAM0 Ligerito entries currently follow `check_ringswitch`, which emits
[fixed pair-selector,rho...]. The new proof maps the selector to an invertible
F128-pair/F256 row map; only nu0-1coordinates are fresh for top proximity.
Future jointPCS code must preserve the origin and order of those fresh rho
coordinates, early commitments, distinct query sets, and roots-before-query
order. The full shared contract is in
[pcs-rbr-route.md](../../artifacts/noninteractive-b/pcs-rbr-route.md).
