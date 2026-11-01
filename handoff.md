# Magnetar Rust: keep it as a research prototype

**Drew, keep Magnetar as a research prototype. Repair the required proof and execution claims before adopting it. In parallel, finish measuring where the current build spends its proving time; use that evidence to choose which costly stages to rebuild.** This is the order in the [current engineering plan](review/plan.md).

The goal is a compact proof that lets someone check a program's execution without receiving or rerunning the program. The implementation has working examples and reproduced rejection checks, but required security and construction claims remain open. The manifest records [0 established security bits against a target of 120](magnetar.json.md): the team has yet to justify a security bound for the whole system. Zero describes missing assurance, rather than a measured attack strength. [Current security assessment](docs/SOUNDNESS-CURRENT.md).

**Confidence is high in keeping it in research. Confidence that it will meet the security and performance targets remains limited.** Successful examples and rejection tests support further engineering; the missing mathematical arguments and implementation requirements still need to be settled. [Required gaps](gaps.json.md).

The latest outside check still stops at the fixed Keccak instruction limit and reports no paper-scale measurements. [Pilot feedback relayed by root](artifacts/communicator-b/postpilot-journal.json.md).

**What would change the recommendation:** close the required construction and security claims, establish the complete [120-bit security bound](review/plan.md), fit both over-budget programs inside the fixed instruction ceiling, and pass the withheld correctness check. An adoption decision also needs measured costs for the workloads and machine being considered. The current build's [stage profile at roughly a million execution rows is UNKNOWN and underway](work/prover-rate/b.md); older timings cannot fill that gap.

The next work has assigned owners in the [dependency plan](review/plan.md):

| Owner | Next result Drew needs |
|---|---|
| Proving team | Measure each stage of the current build; finish checking intermediate values through the arguments that produce them; combine the separate proof checks into the single evaluation argument the paper requires. |
| Proof-size team | Finish checking the public input/output arithmetic and encodings, and how the instruction lookup connects to the rest of the proof. |
| Verifier team | Measure verification on longer executions; make the Keccak and SHA-256 Merkle-path programs fit the fixed instruction ceiling. |
| Integration lead | Complete the security argument for deriving challenges from a standard hash function, account for all losses, and integrate independently checked repairs. |

The teams are staffing concurrent work. Actual running sandbox and worker counts remain **UNKNOWN pending receipts**; requested capacity is no count of running machines. [Current staffing record](work/prover-rate/b.md).

## Latest execution repair

This run began from `f1b9fcf`, identified in the [run plan](review/plan.md). Its retained Keccak guest uses [5,135 retired instructions, down from 7,038](artifacts/verify-growth/recovery-a/root-immediate-summary.json.md). That remains above the [4,096-instruction ceiling](gaps.json.md). The strict request still rejects and produces no proof. The preceding run failed the outside check on that limit. The new pilot candidate `6539be1` failed the same requirement at the next outside check. [Earlier receipt](artifacts/root-a/contract-feedback-rc3.txt.md), [new pilot feedback](artifacts/communicator-b/postpilot-journal.json.md).

The retained guest change kept [861,704 proof bytes at an 8,192-instruction request](artifacts/verify-growth/recovery-a/root-immediate-summary.json.md). This is a matched small-case byte comparison, with native output and rejection checks; it supplies neither a passing fixed-budget result nor a new large-run performance measurement. The SHA-256 Merkle-path budget gap also remains open. [Guest evidence and scope](artifacts/verify-growth/recovery-a/root-immediate-summary.json.md), [remaining obligations](gaps.json.md).

## Construction and security still to establish

The intended machine uses the RV64I base instruction set, immutable public instructions, and separate mutable byte-addressed data memory. Program preprocessing fixes the virtual-instruction expansion. BinaryRouter covers immediate and register shifts, their word variants, and subword stores. The [architecture contract](docs/ARCHITECTURE.md) describes module seams and intended interfaces; the [current security assessment](docs/SOUNDNESS-CURRENT.md) supersedes its historical field and completion statements. The [workload contract](docs/WORKLOADS.md) specifies every guest's seed expansion and exact output bytes. Guest sources are retained in the workspace. [Terms](glossary.md).

The active proof combines BinarySpartan and Virtual Spartan, BinaryTwist for register/memory consistency, BinaryRouter, BinaryShout for instruction lookup, and MosaicPCS over Ligerito with ring switching. The early common witness commitment binds the key, geometry, public input/output and requested instruction count before dependent challenges. Round messages enter the transcript before dependent draws. These repairs have native supporting checks; their complete security composition remains open. [Source assessment](docs/SOUNDNESS-CURRENT.md).

| Required claim | What remains |
|---|---|
| Virtual Spartan | Check virtual intermediate values through the arguments that produce them, without committing those virtual segments. Current committed segments leave this requirement open. |
| One total evaluation argument | Production still has separate witness, program-table and initial-memory openings. An isolated joint construction passed development checks, but its theorem review remains open and it stays outside production. |
| Arithmetic and lookup composition | Finish lifting the public input/output tape's points, weights and encodings, and review the instruction lookup's exact-one selection with the repaired consumers. |
| Noninteractive security | Apply a source-compatible theorem with explicit adversary/query assumptions, extraction premises and every loss. |

These are [declared required gaps](gaps.json.md), detailed in the [source assessment](docs/SOUNDNESS-CURRENT.md) and [noninteractive theorem audit](docs/noninteractive-security-a.md). The [isolated joint-construction receipt](artifacts/root-a/totalpcs/receipt.json.md) records its development checks and increased small-case proof size; it certifies no production repair.

Actual proximity parameters are [149 queries at rate 1/8](magnetar.json.md). They give [123.681 bits per partial level and 120.359 bits for the ten-level union](docs/noninteractive-security-a.md), conditional on the protocol premises. Those figures cover only part of the security accounting. The tape audit's conditional error budget and the complete interactive and noninteractive knowledge bounds remain unresolved. Increasing queries alone cannot supply missing bindings or theorem premises. [Exact accounting and limits](docs/noninteractive-security-a.md).

SHA-256 supplies the standard digest for transcripts and Merkle commitments. The source introduces no trusted setup, curve, lattice or algebraic digest. That construction choice still needs the complete security argument above. [Current assessment](docs/SOUNDNESS-CURRENT.md). The [library ledger](docs/library-choices.md) retains vendoring, licences, primitive comparisons and field-representation caveats. Native ARM execution remains unmeasured in the inherited account; prior emulator evidence stays separately attributed. [Prior account](docs/handoff-before-20261031h.md).

## Measurements: current costs remain unknown

The [current profiling assignment](work/prover-rate/b.md) requires the exact source, binary, guest, input and host before reporting elapsed time, CPU time, resident memory, work and observed parallelism. Root confirms the proof measurement was launched on the frozen starting build; its latest durable checkpoint is still pending a completed proof. [Launch confirmation and limits](artifacts/communicator-b/postpilot-journal.json.md). A longer instruction ceiling on a short halted guest supplies padding, so it cannot establish performance on a genuinely longer execution. [Measurement rules](review/plan.md).

| Scale | Current build: proving rate / proof bytes / verification time / peak memory |
|---|---|
| [About a million rows (2^20)](work/prover-rate/b.md) | **UNKNOWN**; exact-source profiling is underway. |
| [About four million rows (2^22)](review/plan.md) | **UNKNOWN**; no current completed measurement is reported. |

Status and measurement requirements: [current assignment](work/prover-rate/b.md), [plan](review/plan.md).

For context, the older source `464ca04`, before the later field and lookup repairs, completed a Fibonacci-scale proof at [2^20 rows in 447.895 seconds, using 1,579.820 CPU seconds, 6.529 GiB peak memory and 914,816 proof bytes](work/prover-rate/current-release-j.md). It ran on an AMD EPYC-Genoa sandbox with an [8-CPU quota and 16 GiB memory limit](work/prover-rate/current-release-j.md). Its Virtual Spartan, tape, evaluation and RAM stages dominated elapsed time. The receipt distinguishes active instructions from halted rows, sampled stage memory from the lifetime peak, and nested timers from elapsed stage boundaries. These are inherited diagnostics, with no controlled speedup claimed for the current build.

The paper comparison remains [7.2–8.7 million cycles/s, about 599 KiB proof size, 11–13 ms verification and about 6 GiB peak memory at 2^22 on 12 M4 Max performance cores](review/plan.md). Report each measurement on its actual machine; Drew's comparison-machine choice remains open. The historical [1.92×-per-doubling observation and roughly 1,000× diagnosis](work/prover-rate/current-release-j.md) keep their original attribution. Referee dispute `c309bb08b9af` remains open: the disputed scale interval spans two doublings. [Preserved dispute caveat](review/plan.md).

## Rebuild and review the supporting evidence

Vendored dependencies support the locked offline build. The current run reproduced the offline build, native acceptance/rejection controls and guest-output checks on the source in its [baseline receipt](artifacts/root-b/baseline/gates-receipt.json.md). The receipt states their limits: short halted guests leave true-trace growth open, and a program-free directory leaves the external operating-system jail untested. Root also rechecked the security audit’s bound protocol files: the partial audit passes while full certification remains open. [Source-binding confirmation](artifacts/communicator-b/postpilot-journal.json.md). This writing round has performed no new protocol build or security validation.

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

The [noninteractive audit](docs/noninteractive-security-a.md) explains its separate rerun: an audit pass checks calculations and degraded controls; full certification remains open. Independent execution comparisons include [Geth output checks](docs/reference-evm-j.md) and [Jolt outputs and instruction counts](docs/reference-jolt-j.md), with exact source/input adapters and generous execution budgets. They support their recorded cases; the latest Keccak change has its own [native/reference receipt](artifacts/verify-growth/recovery-a/root-immediate-summary.json.md). External claims acceptance, proof security, fixed-budget fit and current-scale measurements remain separate obligations.
