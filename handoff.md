# Magnetar Rust: keep it as a research prototype

**Keep Magnetar as a research prototype. Require the missing mathematical arguments and independent acceptance of the repaired build before adopting it.** Measure the current proof generator stage by stage in parallel, then use those measurements to choose the expensive stages to rebuild. [Engineering plan](review/plan.md).

**Confidence is high in this recommendation. Whether Magnetar will eventually meet its security and performance targets remains uncertain.** The compiled Rust programs have working examples and checks that reject changed proofs and statements. Required construction and security arguments remain unfinished. [Current assessment](docs/SOUNDNESS-CURRENT.md).

The source repair checks the final proof value against data fixed earlier in the proof. Its local tests and compiled Rust development checks pass. The matched small proof is larger; complete security remains open. [Repair](docs/noninteractive-security-d.md), [native checks](artifacts/root-d/post-terminal/gates-receipt.json.md), [size cost](artifacts/root-d/terminal-bytes.json.md).

A complete end-to-end 120-bit bound remains open. This means the team still needs to justify the intended mathematical limit on accepting an invalid proof across the complete system. The manifest records [0 established bits against a target of 120](magnetar.json.md). Zero reports missing assurance; it gives no measured attack strength. Calculations for separate checks leave the argument connecting them unfinished. [Security obligations](docs/noninteractive-security-c.md).

**Reconsider adoption after** the current compiled build passes its build, valid-proof and changed-proof checks; all [36 required claims](review/plan.md) about execution, proof construction and security are settled; the complete security argument is established; and the independent correctness check passes. Two required programs must still finish within the fixed [4,096-instruction budget](docs/SOUNDNESS-CURRENT.md). An adoption decision also needs measurements of proving cost, proof size, verification time and memory on the workloads and machine you plan to use. Current costs for long executions remain **UNKNOWN**. [Measurement requirements](review/plan.md).

Magnetar aims to let someone check a program's execution from a compact proof and a small verification key identifying the program, without receiving or rerunning the program. The intended benefit is useful only when the proof checks establish the claimed execution and the costs suit the workload. The current required gaps prevent that adoption conclusion. [Architecture and limits](docs/SOUNDNESS-CURRENT.md).

The next work has clear owners. The proving team measures current costs and repairs how the separate proof checks fit together. The proof-size team checks the mathematical error limits. The verifier team measures how checking costs grow with longer executions and repairs the two over-budget programs. The lead engineer completes the mathematical security argument and integrates independently checked changes. [Owners and dependencies](review/plan.md).

The latest retained independent correctness check **failed** because one required program did not finish within its instruction budget. It reported no performance measurements. The current pilot failed at Keccak’s fixed budget. [Root’s retained outside-check feedback](artifacts/communicator-d/outside-feedback-rc3.txt.md). The [prior c failure](artifacts/root-c/contract-feedback-rc2.txt.md) remains retained separately.

For the next engineering decision, require completed measurements tied to the exact source, compiled program, input and machine. Separate the instructions actually executed from repeated rows added after a program halts. Older measurements remain useful diagnostics; their costs belong to their recorded version. [Measurement rules](review/plan.md).

## What works, and what still needs proof

The intended machine proves the RV64I fetch-decode-execute loop with public, immutable instructions and separate mutable byte-addressed data memory. Program preprocessing fixes virtual-instruction expansion. BinaryRouter covers immediate/register shifts, word variants and subword stores. Guest sources are retained in the workspace; the [workload contract](docs/WORKLOADS.md) gives each seed expansion and exact output bytes. The [architecture](docs/ARCHITECTURE.md) supplies module seams; its historical completion and field statements are superseded by the [current assessment](docs/SOUNDNESS-CURRENT.md).

[BinarySpartan and Virtual Spartan](glossary.md) check execution arithmetic; BinaryTwist checks registers and memory; BinaryShout checks instruction lookups. MosaicPCS uses Ligerito and ring switching. The early common witness commitment binds the key, proof geometry, public input/output and requested instruction count before dependent challenges; round messages enter the transcript before their dependent challenges. [Source assessment](docs/SOUNDNESS-CURRENT.md).

| Required construction or security obligation | Current position |
|---|---|
| Virtual Spartan | Virtual segments are still committed. The required construction must discharge their values through the arguments that produce them, without those commitments. |
| PCS terminal binding | A new source repair authenticates the final value to data fixed before the final queries and checks its evaluation independently. Local and compiled-command controls pass. A matched small proof records the byte increase; full extraction and composition remain open. [Repair account](docs/noninteractive-security-d.md). |
| One total PCS evaluation argument | Main now integrates one joint authenticated fold and one shared terminal proof for witness, program and initial-memory reductions. The explicit multi-oracle extension still needs extraction/composition review. Its matched2^16 proof grows by77,416bytes. [Source and cost](docs/jointpcs-profile-d.md). |
| Active fields and reduction errors | The public I/O tape now uses full F256 points, weights, equality factors and encoding. Complete active-support, reduction-error and consumer composition accounting remains open, including BinaryShout's exact-one selection. |
| Extraction and Fiat–Shamir | Conditional row recovery has supporting native tests. The actual folded PCS oracles, protocol prefixes, terminal consumers and hash interface still need a source-compatible knowledge argument. |

The terminal repair changes proof encodings and advances the transcript domain; existing proofs are incompatible. Its parameter and byte model includes the revealed final vector. [Source and cost model](docs/noninteractive-security-d.md).

These positions follow the [current source assessment](docs/SOUNDNESS-CURRENT.md), [declared gaps](gaps.json.md), [isolated joint-construction receipt](artifacts/root-a/totalpcs/receipt.json.md) and [compiler-premise audit](docs/noninteractive-security-c.md). Each reduction's complete knowledge error and the composed interactive/noninteractive error remain **UNKNOWN**.

Actual proximity parameters are [S = 149 queries and rate 1/8](magnetar.json.md). The conditional budget is [123.681 bits per partial level and 120.359 bits for a ten-level union](review/plan.md). The tape weighting/direct-check sub-budget is conditionally [309/2^256](docs/SOUNDNESS-CURRENT.md), excluding its nine sumchecks, PCS and noninteractive composition. The paper's per-round statistical target, a composed interactive bound and a concrete noninteractive resource bound are separate claims. The commission supplies no numeric adversary-query cap. [Scope and theorem premises](docs/noninteractive-security-c.md).

SHA-256 supplies transcript and Merkle hashing; the source introduces no trusted setup, curve, lattice or algebraic digest. The complete security argument remains required. [Assessment](docs/SOUNDNESS-CURRENT.md).

## Evidence that can be reproduced

The current packed source passes588workspace tests and fresh native controls. Its matched e16 proof remains957404B, byte identical to the preceding joint proof. Exact tape contraction reduces sampled tapeCPU15.74→0.57s in a same-executable pair; packed Spartan measures32.39CPU seconds versus40.70 in the preceding run. Scheduling varies; these are diagnostics, not a paper-scale speed claim. [Tape measurement](docs/tape-construction-root-d.md), [packed measurement](docs/packed-spartan-root-d.md). Full RAM addressing and ECALL a1 register binding remain required source-level repairs.

The repaired source passed [all four native development gates: offline locked build, selfcheck, current binding and hash-output references](artifacts/root-d/post-terminal/gates-receipt.json.md). The receipt binds the source, binaries and Rust toolchain to an AMD EPYC-Genoa host with an [8-CPU quota and 16 GiB memory limit](artifacts/root-d/post-terminal/gates-receipt.json.md). The [earlier baseline](artifacts/root-c/baseline/gates-receipt.json.md) retains its own source attribution. A program-free working directory does not establish an OS access-denial jail. Current-release gates must be rerun after integration. [Scope](docs/SOUNDNESS-CURRENT.md).

The terminal repair increased a matched control proof from [489,492 to 504,564 bytes, adding 15,072 bytes entirely in Mosaic](artifacts/root-d/terminal-bytes.json.md). Both requests use the same program, input and public instance, with [512 rows, 258 retired instructions and an 8,192-instruction request](artifacts/root-d/terminal-bytes.json.md). The key remains [155 bytes, with changed contents](artifacts/root-d/terminal-bytes.json.md). This is a small-case correctness cost, with no paper-scale speed or size claim.

The integrated tape-field repair changed the matched small proof from [473,348 to 473,364 bytes, with the same 155-byte key](artifacts/root-b/tape-byte-ledger.json.md). The control has [256 rows and 178 retired instructions at an 8,192-instruction request](artifacts/root-b/tape-byte-ledger.json.md). This establishes a small-case byte cost; paper-scale size and full security remain open. The [new Keccak guest](docs/keccak4712-d.md) retires4,712 instructions, down from5,135; the byte-identical source rebuild, reference output and native proof controls pass. It remains616 instructions over4,096. SHA-256 Merkle-path remains32,651–32,653 in the earlier existing-ELF checks; both strict requests reject. Their outputs match at a larger diagnostic budget. These counts show the present gap; they establish no impossibility result. The retained outside failure remains the acceptance evidence.

| Scale | Current proving rate / proof bytes / verification time / peak memory |
|---|---|
| [2^20 rows](review/plan.md) | **UNKNOWN for current joint-v5**. The preceding terminal-v4 source has a completed diagnostic:521.621353s wall,2074.361523sCPU,1111412Bproof,6842108KiBRSS at732652retired/1048576rows. [Source-bound profile](docs/prover-profile-d-repaired.md). |
| [2^22 rows](review/plan.md) | **UNKNOWN**; no completed current measurement is reported. |

The frozen implementation before the terminal repair has a newly completed, independently checked diagnostic at [2^20 rows: 569.852846 seconds elapsed, 1,965.432099 CPU seconds, 6.5292 GiB kernel peak RSS, 905,332 proof bytes and a 155-byte key](docs/prover-profile-d-independent.md). It ran on [AMD EPYC-Genoa with an 8-CPU quota and 16 GiB limit, executing 732,652 instructions in 1,048,576 rows](docs/prover-profile-d-independent.md). The source and binary match the frozen inherited build. This is one run with overlapping development controls; timing was reconciled against its original samples rather than independently remeasured. That measurement predates the terminal-v4 and current joint-v5 constructions. The current joint-v5 quick profile at2^16rows measures60.401585s wall,118.385926sCPU,957404Bproof,1592348KiBRSS. Its155Bkey and public instance match the terminal-v4 quick control. [Quick comparison and limits](docs/jointpcs-profile-d.md).

| Dominant interval in that inherited-source run | Elapsed time |
|---|---:|
| Virtual Spartan | [141.014 seconds](docs/prover-profile-d-independent.md) |
| Public output tape | [91.511 seconds](docs/prover-profile-d-independent.md) |
| BinaryShout | [68.719 seconds](docs/prover-profile-d-independent.md) |
| RAM BinaryTwist | [65.063 seconds](docs/prover-profile-d-independent.md) |

Those intervals account for [64.28% of elapsed time](docs/prover-profile-d-independent.md). Use the [full stage table](artifacts/prover-rate/d/profile/profile-report.md) and [paper cost model](artifacts/prover-rate/d/profile/paper-model.md) to choose construction work. Stage CPU/RSS are sampled; stage RSS is a lower bound. No paper per-stage timing or cross-machine speedup is inferred. The [independent account](docs/prover-profile-d-independent.md) retains source/binary/input bindings, native controls, occupancy and timer limits.

The older, separately bound profile measured [447.895 seconds, 1,579.820 CPU seconds, 6.529 GiB peak memory and 914,816 proof bytes at 2^20 rows](work/prover-rate/current-release-j.md), on an [AMD EPYC-Genoa sandbox with an 8-CPU quota and 16 GiB limit](work/prover-rate/current-release-j.md), before later field/lookup repairs. Its dominant stages were Virtual Spartan, tape, PCS evaluation and RAM. Exact source, guest, input, active/halted rows and timer scope remain in that linked receipt.

The paper comparison is [7.2–8.7 million cycles/s, about 599 KiB, 11–13 ms verification and about 6 GiB at 2^22 on 12 M4 Max performance cores](review/plan.md). Cross-machine ratios supply no measured speedup. The inherited [1.92×-per-doubling observation and roughly 1,000× diagnosis](work/prover-rate/current-release-j.md) retain their attribution; the [scale-interval dispute remains open](review/plan.md). Raising the request on a short halted program supplies padding, not a genuinely longer execution.

Dependencies are vendored for offline builds. The [library ledger](docs/library-choices.md) records RustCrypto SHA-256 and Rayon adoption; custom field, PCS, Merkle and transcript choices; rejected alternatives; licences; and representation/measurement caveats. Native ARM execution remains unmeasured in the [inherited platform account](docs/handoff-before-20261031h.md). Independent [Geth](docs/reference-evm-j.md) and [Jolt](docs/reference-jolt-j.md) comparisons support their recorded output cases, rather than the complete proof-security or fixed-budget claim.

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

Use the source, binary, input and host bindings in each receipt. This writing round adds no new native protocol validation. Actual live workers and physical boxes remain **UNKNOWN pending receipts**; root owns their census. [Current plan](review/plan.md).
