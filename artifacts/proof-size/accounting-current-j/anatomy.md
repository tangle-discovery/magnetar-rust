---
kind: evidence
---
# Current proof bytes

Use **[905,316 bytes](../../../artifacts/proof-size/accounting-current-j/summary.json.md)** as the measured size of the repaired million-row proof. Keep the claimed security level at zero until the complete security proof is established. For the next size investigation, examine the unchanged proof of claims about execution data: it occupies [517,548 bytes](../../../artifacts/proof-size/accounting-current-j/summary.json.md). Finish the security repairs before trying size reductions.

Confidence is high in the byte counts: every byte is assigned exactly once, the Rust programs that read proof files agree, and both retained proofs verify. I reproduced the short proof and checked the lead's large proof without repeating its large proving run. Security and speed remain separate, unresolved assessments.

| Same program, input and public output | Before bytes | Current bytes | Change |
|---|---:|---:|---:|
| Short execution | [462,812](../../../artifacts/proof-size/accounting-current-j/summary.json.md) | [457,220](../../../artifacts/proof-size/accounting-current-j/summary.json.md) | [−5,592](../../../artifacts/proof-size/accounting-current-j/summary.json.md) |
| Million-row execution | [914,808](../../../artifacts/proof-size/accounting-current-j/summary.json.md) | [905,316](../../../artifacts/proof-size/accounting-current-j/summary.json.md) | [−9,492](../../../artifacts/proof-size/accounting-current-j/summary.json.md) |

A repaired check of program instructions explains most of the saving. Added version labels and a record of the exact instruction limit offset part of it. The large proof about execution data stays the same size. These are measurements across security repairs, not evidence of equal security or faster proving.

Revise these counts if an independent rerun finds different bytes, a missing category or a source/input mismatch. Completing the security proof would change the security declaration. The older inherited measurement remains **UNKNOWN** because its original source code and workload cannot be identified.

[Exact opening/category tables and input identities](../../../artifacts/proof-size/accounting-current-j/summary.json.md), [native checks and limitations](current-method.md), and [rerun instructions](../../../artifacts/proof-size/accounting-current-j/rerun.sh.md) support the next engineering decision. The security target remains unchanged.
