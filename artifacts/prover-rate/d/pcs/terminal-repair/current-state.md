---
kind: process
---
# PCS: accounting repaired; root review pending

Review the joint module and separate integration proposals. Status: PARTIAL_EXPERIMENTAL; full-system bits 0; all required gaps retained.

Current 2^20 profile: UNKNOWN until complete native receipt and honest verification.

| Matched repaired-terminal diagnostic | Before | Joint proposal |
|---|---:|---:|
| Terminal arguments, including G/ROM/RAM0 | 3 | 1 |
| Proof bytes | 480244 | 608572 |
| VK bytes | 155 | 155 |

The +128328 B increase is entirely in Mosaic. Canonical model/Rust/Python agree, accounting for all source paths and four bottom F256 values (128 B; zero raw length-prefix bytes). The request is 4096 cycles, with 133 retired RV64I instructions and 256 padded virtual rows. Paper-scale rate/size remain UNKNOWN. [Assessment and byte evidence](../../artifacts/prover-rate/d/pcs/terminal-repair/assessment.md).

Passed: both offline locked builds, selfcheck 14/14, fresh current-binding; workspace 578 pass/2 ignored/0 fail; native honest verification, 8 before/10 after rejections, three kernel read denials per arm. Complete inventory: 315 G + one ROM + two RAM0 claims. [Receipt](../../artifacts/prover-rate/d/pcs/terminal-repair/receipt.json.md).

Checked source packet 0267230c6ed102a62325a9569377aee456fec91f; pushed executables/evidence 927467cedca992e9e9d3c370918021123755f3de; configured restricted ref sandbox-13b4e49251ff. Actual source is base 40cb0bb plus [hashed proposals/modules](../../artifacts/prover-rate/d/pcs/terminal-repair/source-manifest.json.md); no integrated candidate SHA. Recovered 8b06cd3/79d77df stays preserved. Old 473364→633468 B prices pre-terminal source.

This worker owns joint modules/adapters. Root owns evalarg export, terminal serde, params, C3/VK/shared field/hash/transcript integration and the extractor/NI theorem. [Common Statement and virtual boundary](../../artifacts/prover-rate/d/pcs/terminal-repair/interface.md): ordered label/full params/root/F256 point/value, labels G0/ROM1/RAM0_2. Adaptive multi-oracle extraction, NI and virtual discharge (including MissingConsumer(0)) remain OPEN. S149/rho1/8 arithmetic is conditional, not full-system security.

API Sandbox sandbox-13b4e49251ff, host fcf4dd2fc3b4, 8-CPU quota/16 GiB; native/provider IDs differ from history. Saved-source continuity is verified; same-session continuity is false. Codex gpt-6.1-sol/xhigh flags observed; openai/subscription declared; admission/seat/turn counts UNKNOWN; API profile reports bare Sandbox. All 25 canonical mount hashes match; required inputs/skills were read/applied. [Exact session/materialization receipt](../../artifacts/prover-rate/d/pcs/terminal-repair/identity.json.md).

No active binary rebuild, tuning or promotion. Historical rc3opt3/1.92x/1000x remain unvalidated; c309bb08b9af stays open. Target: 7.2M cycles/s with all soundness premises. [Failed paths/resolutions](../../artifacts/prover-rate/d/pcs/terminal-repair/failed-paths.json.md).

Driver attempt 2 retains the same native/provider session as the preceding turn; frozen binary digests match. Final Knowledge publication is blocked by the failed mutation-epoch read, reported once through report_blocked; its consolidated packet is durable in git. Root rc4 still fails Keccak at 4096 cycles. [Continuation](../../artifacts/prover-rate/d/pcs/terminal-repair/continuation-receipt.json.md), [store blocker](../../artifacts/prover-rate/d/pcs/terminal-repair/knowledge-blocker.json.md), [outside check](../../artifacts/prover-rate/d/pcs/terminal-repair/external-check.json.md).

Both knowledge_read#1 and coordinator retry knowledge_read#2 failed behind the same global writer lock. No third read was made. Code/evidence and this current-state copy are being submitted as one all-new-page batch; the final owned state-page update remains pending.

The single 67-page knowledge_record call timed out after 300 seconds without a mutation receipt. Publication outcome is UNKNOWN and no duplicate write was attempted. Code/evidence, the exact proposal and timeout are preserved in the configured restricted git ref for root recovery.
