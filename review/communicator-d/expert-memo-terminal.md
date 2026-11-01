# Magnetar adoption decision

Drew: **keep Magnetar as a research prototype; defer production adoption.** I have high confidence in this decision. Security assurance and performance on genuinely long executions remain unestablished. Engineers should first reproduce the repaired release’s checks.

The terminal repair fixes a real checking omission: the verifier now independently calculates the final value from data fixed before its random queries. Six honest cases passed; thirty altered cases rejected. That supports this local repair. Compiled-command release gates and actual full-proof byte accounting remain pending: **UNKNOWN**. Old proofs are incompatible, and earlier performance measurements cannot qualify the repair. [Terminal security](../../docs/noninteractive-security-d.md), [verify-growth](../../work/verify-growth-d.md).

Whole-system established security remains **zero; target 120 bits**. Zero records missing assurance, not a measured attack strength. Conditional query calculations exceeding 120 bits cover only part of the argument. Commitment extraction, the theorem converting interactive checks into hash-based proofs, and all combined error losses remain open. [Soundness](../../docs/SOUNDNESS-CURRENT.md).

Other required gaps include checking virtual values without committing them, one combined table-evaluation argument, register/RAM/bytecode checks, shifts/stores, and independent RV64I execution agreement. Local passes do not close these obligations. [Soundness](../../docs/SOUNDNESS-CURRENT.md), [contract feedback](../../artifacts/root-c/contract-feedback-rc2.txt.md).

Keccak and Merkle guests still exceed the unchanged 4,096-instruction ceiling. The earlier candidate failed there; its rate, size, verification time and memory were unmeasured. Current repaired-source scaling is **UNKNOWN**; increasing a halted guest’s budget supplies no evidence of longer execution. [Verify-growth](../../work/verify-growth-d.md), [contract feedback](../../artifacts/root-c/contract-feedback-rc2.txt.md).

I would reconsider after a complete applicable security argument, closure of required gaps, and independent release acceptance. **Next:** finish compiled-command and actual-byte gates, then measure genuine execution growth with honest and tampering controls on the same repaired source. Preserve the fixed acceptance limits. [Plan](../plan.md).

Questions returned by page:

- **Plan:** Who owns each remaining acceptance receipt?
- **Soundness:** Where is the complete composed security bound?
- **Terminal security:** Which extraction/compiler premises remain unsupported?
- **Verify-growth:** Where are repaired-source scaling and strict-budget guest receipts?
- **Contract feedback:** Has a newer candidate passed the unchanged check?
