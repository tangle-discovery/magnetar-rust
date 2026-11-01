# Magnetar Rust: keep it as a research prototype

**Keep Magnetar as a research prototype. Before adopting it, require the missing proof arguments, programs that finish within the fixed instruction budget, and independent acceptance of the repaired build.** Measure the current prover stage by stage in parallel, then use those measurements to choose the expensive stages to rebuild. [Engineering plan](review/plan.md).

**Confidence is high in this recommendation. Confidence in eventual security and performance remains limited.** Native examples and rejection checks support continued engineering, while required construction and security claims remain open. [Current assessment](docs/SOUNDNESS-CURRENT.md).

A complete end-to-end 120-bit bound remains open. The manifest records [0 established bits against a target of 120](magnetar.json.md). Zero means the complete security argument is missing; it is not a measured attack strength. The conditional calculations for one part of the proof cannot establish security for the whole system. [Security obligations](docs/noninteractive-security-c.md).

**Reconsider adoption when** the current build passes its native build, honest-proof and rejection checks; all [36 required claims](review/plan.md) are settled; the complete security bound is established; and the independent correctness check passes. This includes making Keccak and the SHA-256 Merkle-path program fit the [4,096-instruction ceiling](docs/SOUNDNESS-CURRENT.md). Adoption also needs measured proving cost, proof size, verification time and memory on the workloads and machine you intend to use. Current large-run costs remain **UNKNOWN**. [Measurement requirements](review/plan.md).

The latest retained outside check **failed** because Keccak did not halt within its instruction budget. It reported no performance measurements. A new successful outside verdict is **UNKNOWN**. [Outside-check receipt](artifacts/root-c/contract-feedback-rc2.txt.md).

Next, the proving team measures current costs and repairs the handling of intermediate values and the combined evaluation proof. The proof-size team completes the field and error accounting and instruction-lookup review. The verifier team measures growth on genuinely longer executions and repairs both over-budget programs. Root completes the extraction and noninteractive security argument and integrates checked changes. [Owners and dependencies](review/plan.md). [Technical terms](glossary.md).

## What works, and what still needs proof

The intended machine proves the RV64I fetch-decode-execute loop with public, immutable instructions and separate mutable byte-addressed data memory. Program preprocessing fixes virtual-instruction expansion. BinaryRouter covers immediate/register shifts, word variants and subword stores. Guest sources are retained in the workspace; the [workload contract](docs/WORKLOADS.md) gives each seed expansion and exact output bytes. The [architecture](docs/ARCHITECTURE.md) supplies module seams; its historical completion and field statements are superseded by the [current assessment](docs/SOUNDNESS-CURRENT.md).

BinarySpartan and Virtual Spartan check execution arithmetic; BinaryTwist checks registers and memory; BinaryShout checks instruction lookups. MosaicPCS uses Ligerito and ring switching. The early common witness commitment binds the key, proof geometry, public input/output and requested instruction count before dependent challenges; round messages enter the transcript before their dependent challenges. [Source assessment](docs/SOUNDNESS-CURRENT.md).

| Required construction or security obligation | Current position |
|---|---|
| Virtual Spartan | Virtual segments are still committed. The required construction must discharge their values through the arguments that produce them, without those commitments. |
| One total PCS evaluation argument | Production opens the witness, program table and initial memory separately. The isolated joint construction has development evidence; production integration and its theorem remain open. |
| Active fields and reduction errors | The public I/O tape now uses full F256 points, weights, equality factors and encoding. Complete active-support, reduction-error and consumer composition accounting remains open, including BinaryShout's exact-one selection. |
| Extraction and Fiat–Shamir | Conditional row recovery has supporting native tests. The actual folded PCS oracles, protocol prefixes, terminal consumers and hash interface still need a source-compatible knowledge argument. |

These positions follow the [current source assessment](docs/SOUNDNESS-CURRENT.md), [declared gaps](gaps.json.md), [isolated joint-construction receipt](artifacts/root-a/totalpcs/receipt.json.md) and [compiler-premise audit](docs/noninteractive-security-c.md). Each reduction's complete knowledge error and the composed interactive/noninteractive error remain **UNKNOWN**.

Actual proximity parameters are [S = 149 queries and rate 1/8](magnetar.json.md). The conditional budget is [123.681 bits per partial level and 120.359 bits for a ten-level union](review/plan.md). The tape weighting/direct-check sub-budget is conditionally [309/2^256](docs/SOUNDNESS-CURRENT.md), excluding its nine sumchecks, PCS and noninteractive composition. The paper's per-round statistical target, a composed interactive bound and a concrete noninteractive resource bound are separate claims. The commission supplies no numeric adversary-query cap. [Scope and theorem premises](docs/noninteractive-security-c.md).

SHA-256 supplies transcript and Merkle hashing; the source introduces no trusted setup, curve, lattice or algebraic digest. The complete security argument remains required. [Assessment](docs/SOUNDNESS-CURRENT.md).

## Evidence that can be reproduced

The inherited native baseline passed the offline locked build, [14 selfchecks without skips, binding controls and 34 hash-output cases](artifacts/root-c/baseline/gates-receipt.json.md). These are development checks on their recorded source and binaries. A program-free working directory does not establish an OS access-denial jail. Current-release gates must be rerun after integration. [Scope](docs/SOUNDNESS-CURRENT.md).

The integrated tape-field repair changed the matched small proof from [473,348 to 473,364 bytes, with the same 155-byte key](artifacts/root-b/tape-byte-ledger.json.md). The control has [256 rows and 178 retired instructions at an 8,192-instruction request](artifacts/root-b/tape-byte-ledger.json.md). This establishes a small-case byte cost; paper-scale size and full security remain open. The earlier Keccak improvement reached [5,135 retired instructions](artifacts/verify-growth/recovery-a/root-immediate-summary.json.md), still above the fixed budget. The later outside failure remains the acceptance evidence.

| Scale | Current proving rate / proof bytes / verification time / peak memory |
|---|---|
| [2^20 rows](review/plan.md) | **UNKNOWN**; exact-source stage profile remains required. |
| [2^22 rows](review/plan.md) | **UNKNOWN**; no completed current measurement is reported. |

The older, separately bound profile measured [447.895 seconds, 1,579.820 CPU seconds, 6.529 GiB peak memory and 914,816 proof bytes at 2^20 rows](work/prover-rate/current-release-j.md), on an [AMD EPYC-Genoa sandbox with an 8-CPU quota and 16 GiB limit](work/prover-rate/current-release-j.md), before later field/lookup repairs. Its dominant stages were Virtual Spartan, tape, PCS evaluation and RAM. Exact source, guest, input, active/halted rows and timer scope remain in that linked receipt.

The paper comparison is [7.2–8.7 million cycles/s, about 599 KiB, 11–13 ms verification and about 6 GiB at 2^22 on 12 M4 Max performance cores](review/plan.md). Cross-machine ratios supply no measured speedup. The inherited [1.92×-per-doubling observation and roughly 1,000× diagnosis](work/prover-rate/current-release-j.md) retain their attribution; the [scale-interval dispute remains open](review/plan.md). Raising the request on a short halted program supplies padding, not a genuinely longer execution.

Dependencies are vendored for offline builds. The [library ledger](docs/library-choices.md) records RustCrypto SHA-256 and Rayon adoption; custom field, PCS, Merkle and transcript choices; rejected alternatives; licences; and representation/measurement caveats. Native ARM execution remains unmeasured in the [inherited platform account](docs/handoff-before-20261031h.md). Independent [Geth](docs/reference-evm-j.md) and [Jolt](docs/reference-jolt-j.md) comparisons support their recorded output cases, rather than the complete proof-security or fixed-budget claim.

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

Use the source, binary, input and host bindings in each receipt. This writing round adds no new native protocol validation. Actual live workers and physical boxes remain **UNKNOWN pending receipts**; root owns their census. [Current plan](review/plan.md).
