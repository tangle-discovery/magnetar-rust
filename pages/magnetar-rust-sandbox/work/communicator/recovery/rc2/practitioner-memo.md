# Magnetar: next engineering decision

Drew—keep rc2 in repair and diagnostic measurement, with performance tuning gated. I have high confidence in that decision; completion timing remains unknown. Full-system security is **UNKNOWN**. The manifest’s `security_bits=0` means no complete bound is established; the target remains [120 bits](../../../../magnetar.json.md).

There is real progress: rc2 repairs public JSON and exact-length input handling. Earlier integrated repairs strengthened register, memory and router arithmetic and replaced the flawed lookup check. Passing development controls support retaining those changes. They leave construction and security obligations open. [Release](../../../../release/rc2.md); [repair ledger](../../../../gaps.json.md).

Keep the fixed [4096 retired-instruction ceiling](../../../../docs/SOUNDNESS-CURRENT.md). Requested-budget binding was repaired, but the supplied Keccak and SHA-256 Merkle-path guests still exceed that ceiling on known inputs. The outside verdict remains NOT SOLVED. Guest implementation repair and enforcement of the budget are separate tasks.

The security ledger is a useful partial audit, not the whole theorem. Its parameter calculation gives about [120.36 conditional bits](../../../noninteractive-a.md), while remaining output-tape paths have a conditional budget below the target before other costs. This fails to certify security; it does not demonstrate an attack. The missing result must cover the actual code, every reduction, and the losses from deriving challenges with hashes, including extraction of a valid witness.

Current [2^20 and 2^22 performance metrics are UNKNOWN](../../../../docs/SOUNDNESS-CURRENT.md). Older timing and proof-size measurements predate later field and lookup repairs. Independently recomputing the profiler’s small calibration validates accounting, not a new large-run speedup. [Profiler evidence](../../../prover-rate/run-a.md).

Next owners, following the [dependency plan](../../../../review/plan.md):

- **Verify-growth:** repair the fixed-budget guests and measure scaling on genuinely executed traces.
- **Proof-size:** finish output-tape arithmetic and lookup composition review.
- **Prover-rate:** prove derived trace values without committing them, deliver the required single evaluation argument, and publish the exact-release profile.
- **Soundness engineer:** establish the applicable whole-system theorem and complete error ledger.
- **Root:** integrate checked repairs, reconcile independent-reference evidence, and obtain outside acceptance.

I would lift the gate after those construction obligations close, the complete security bound is supported, and the unchanged correctness gate passes. Independently reproduced measurements of that repaired release would then justify choosing performance work.
