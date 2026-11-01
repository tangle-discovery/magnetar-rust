# Magnetar adoption decision

**Keep Magnetar as a research prototype; defer production adoption.** I have high confidence in that recommendation; eventual production readiness remains UNKNOWN. Drew: prioritize construction and security repairs, alongside diagnostic measurement. Defer speed tuning until required gaps close. [Plan](../plan.md), [soundness](../../docs/SOUNDNESS-CURRENT.md).

The target is 120-bit security. Recorded established security is zero because the complete argument is missing; this reports missing assurance, not measured attack strength. The roughly 120.36-bit calculation covers ten conditional commitment-check levels, not whole-system security. [Soundness](../../docs/SOUNDNESS-CURRENT.md).

Native selfchecks, hash-output cases and binding rejection controls passed on their recorded sources. Six witness-recovery scenarios also passed under stated oracle assumptions. These checks leave construction and noninteractive security obligations open. [Soundness](../../docs/SOUNDNESS-CURRENT.md), [noninteractive security](../../docs/noninteractive-security-c.md).

The outside check of run c's second candidate failed: Keccak did not halt within 4,096 executed instructions. Speed, proof size, verification time and peak memory were unmeasured there. [Feedback](../../artifacts/root-c/contract-feedback-rc2.txt.md). Current-source million-instruction performance remains UNKNOWN in these pages; historical measurements belong to older code. [Soundness](../../docs/SOUNDNESS-CURRENT.md), [state](../state-20261101c.md).

**Questions for the researchers, by page:**

- [Soundness](../../docs/SOUNDNESS-CURRENT.md): Can virtual values be checked without committing them, all commitment evaluations combined into one argument, and the complete error ledger closed?
- [Noninteractive security](../../docs/noninteractive-security-c.md): Which exact theorem covers the implemented transcript and witness recovery? Applicable extraction and finite constants remain UNKNOWN; no numeric adversary-query budget was supplied.
- [Feedback](../../artifacts/root-c/contract-feedback-rc2.txt.md) and [soundness](../../docs/SOUNDNESS-CURRENT.md): Can faithful Keccak and Merkle-path guests meet the unchanged 4,096-instruction limit? The feedback demonstrates Keccak failure; Merkle remains an obligation.
- [State](../state-20261101c.md) and [plan](../plan.md): Where are independently reproduced current-source measurements of genuinely executed traces, with hardware identified?

**I would reconsider adoption** after these gaps close, a complete 120-bit implementation argument is independently checked, and the unchanged outside check passes, including true-trace scaling and verification without the program. [Plan](../plan.md), [soundness](../../docs/SOUNDNESS-CURRENT.md).

