---
kind: evidence
---
# Proof evidence crosscheck — edits required

Integrate the proposed evidence edits and format-checker patch. The published size totals and byte partitions reconcile with retained proofs, and rebuilt native code accepts both current proofs. The published page still needs current state links, an explicit paper comparison regime, and a checker that reads its current proof format. Confidence is high in this bounded accounting result; whole-system acceptance remains UNESTABLISHED.

The large proof is [905,316 bytes](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md), a [9,492-byte reduction](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md) from the matched execution before repair. Its paper reference is [599 KiB = 613,376 bytes](../../artifacts/proof-size/evidence-crosscheck-j/benchmark-regime.json.md), leaving [291,940 bytes](../../artifacts/proof-size/evidence-crosscheck-j/benchmark-regime.json.md) above that reference. This is a byte comparison across protocol repairs. [Baseline Rust 1.99.1 and repaired Rust 1.90.0](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md) ran on different boxes; these observations establish neither a timing gain nor equal security.

| Finding | Evidence and proposed action |
|---|---|
| Current Shout checker rejects the current proof | The linked checker assumes ten sections. The strict-budget proof has eleven. [Failure](../../artifacts/proof-size/evidence-crosscheck-j/original-codec-current.log.md); [isolated patch](../../artifacts/proof-size/evidence-crosscheck-j/proposed-codec-format.patch.md). Explicit format selection checks both formats. |
| Two repair-state links precede completed work | All [24 destinations](../../artifacts/proof-size/evidence-crosscheck-j/linked-pages.json.md) exist; the field and Shout links lead to early work-in-progress. [Current replacements](../../artifacts/proof-size/evidence-crosscheck-j/replacement-link-pages.json.md) were read. |
| Paper regime needs explicit placement | [Benchmark source and conversion](../../artifacts/proof-size/evidence-crosscheck-j/benchmark-regime.json.md): [2^22 cycles, 120 bits, 12 M4 Max performance cores, 128 GiB, one prover process, median of three after warm-up](../../artifacts/proof-size/evidence-crosscheck-j/benchmark-regime.json.md). The current [2^20](../../artifacts/proof-size/evidence-crosscheck-j/benchmark-regime.json.md) run is a single diagnostic. |
| Producer source requires the retained recovery route | Original producer commit objects and executable bytes are unavailable locally. The committed source bundle restores an exact full tree; all [1,068 source-file hashes](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md) match. Original executable identifiers remain receipt observations. |
| Test coverage differs from proof geometry | The retained [77+4+3](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md) tests pass on their own fixtures. Fresh native verification separately checks the actual large proof. The proposed command includes the retained release/offline/locked options. |

[Proposed page patch](../../artifacts/proof-size/evidence-crosscheck-j/proposed-run-j.patch.md) targets the audited snapshot; the lead must review it against any later edits. Its original Knowledge receipt digest is `sha256:dbe1959cace2502519f71eb65f8c64dbf548bf01daf67010a6b1dc77346c2734`. The original lead page remains untouched.

Executed: offline locked release build; native full-proof verification and active-section decode/re-encode for both retained current proofs; all large before/after offsets, categories, opening ranges and totals; all four small paired counts; source-file and linked-artifact comparisons. The [audit calibration](../../artifacts/proof-size/evidence-crosscheck-j/calibration.json.md) rejects six degraded evidence variants for the expected reasons. The [format calibration](../../artifacts/proof-size/evidence-crosscheck-j/codec-calibration.log.md) accepts three real proofs and rejects five malformed or mismatched cases. Prior native rejection controls were reviewed as retained results, not rerun.

Keep the 120-bit target and the manifest declaration at zero. Source assertions reconfirm [Tape's F128 outer weighting and 16-byte D4 value](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md). Shout collision terminal values still lack separate absorption before lookup coefficients; the generic Fiat–Shamir premise remains UNKNOWN. The historical bind25b measurement, complete noninteractive losses, common-commitment/consumer obligations, the required paper-scale row and whole-system theorem remain open. Small tests and proof geometry establish their stated scopes only.

Rerun from the audit branch after fetching the named worker refs:

```sh
bash artifacts/proof-size/evidence-crosscheck-j/rerun.sh /home/agent/inputs
```

This rebuilds the decoder and checks retained bytes without proving again. [Machine-readable result](../../artifacts/proof-size/evidence-crosscheck-j/audit-report.json.md) records commands, source versions, hashes, hardware scope and limits. Worker `magnetar-rust-sandbox-20261031j:s1:s6`, box `sandbox-16d8d5fa7bf4`, host `3bbf80d75dde`, branch `runs/magnetar-rust-sandbox-20261031j/sandbox-16d8d5fa7bf4`; initial state recorded within fifteen minutes. Root owns the main recommendation and cold-reader assessment. Render quality is UNKNOWN in this leaf.
