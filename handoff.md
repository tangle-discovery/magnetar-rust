# Magnetar Rust: finish the proof repairs, then rebuild the costly stages

**Keep Magnetar as research code. Next, finish the proof-security repairs and make the two over-budget guests fit the fixed instruction limit. In parallel, measure where the current release spends its proving time. Use that evidence to choose the major redesign before tuning small kernels.** This is the engineering order in the [current plan](review/plan.md).

Magnetar aims to let someone check a program's execution from a compact proof, without receiving or rerunning the program. Working proofs and reproduced rejection checks support further engineering, while acceptance remains open. The manifest reports [0 established security bits against a target of 120](magnetar.json): the team has yet to establish a security bound for the whole system. This describes missing assurance, rather than a measured attack strength. The [open obligations](gaps.json) remain the reason to keep it in research.

**Confidence is high that repairs must come first; confidence in eventual security and speed is still limited.** Successful examples and rejection tests support the repaired paths. They cannot settle the remaining mathematical arguments. The [plan](review/plan.md) also requires new measurements before crediting performance gains.

The next work has concrete owners:

- **Proving team:** check intermediate values through the arguments that produce them, without committing those values; combine separate proof openings into the single evaluation argument the paper requires. Publish the current release's stage costs.
- **Proof-size team:** finish checking arithmetic and encodings, including the public input/output tape, and review how the repaired bytecode lookup joins the rest of the proof.
- **Verifier team:** measure verification on genuinely longer executions; improve the Keccak and SHA-256 Merkle-path guests to meet the [4,096-instruction ceiling](gaps.json).
- **Root:** finish the security argument for challenges derived from hashes, account for every loss, and integrate independently checked repairs. [Ownership and dependencies](review/plan.md).

**What changes this recommendation:** a complete [120-bit security derivation](review/plan.md), both guests meeting the fixed ceiling, and acceptance by the withheld correctness check would clear the way for performance redesign. Choosing that redesign also needs the measured breakdown of the current release. Until then, current large-execution costs and performance gains remain unknown.

## Evidence and detail

The results below are inherited from the preceding work. This continuation starts from the source named in the [current plan](review/plan.md); it has not remeasured these results. Current large-trace metrics and actual admitted box count remain unknown. The plan's fourteen-box target is requested capacity.

## Reproduced baseline

The offline locked release build passed on source `a72a28c`, retaining the protocol code from `9d14b0f`. The native selfcheck passed [14 checks with no skips](artifacts/root-j/gate-1.log). Honest verification succeeds; changed output, wrong key and sampled byte flips reject. The stronger native control rejects an impossible algebraic relation and a coordinated polynomial mutation built from the current prefix and honest message challenge. FIPS guest-output checks passed [34 cases](artifacts/root-j/fips.json). The [receipt](artifacts/root-j/gates-receipt.json) records commands, source, executable digests and hardware.

This host is an AMD EPYC-Genoa sandbox with an [8-CPU quota and 16 GiB memory limit](artifacts/root-j/gates-receipt.json), using [Rust 1.90.0, opt-level 3, thin LTO and four codegen units](artifacts/root-j/gates-receipt.json). A missing compiler and stale `sccache` environment setting were corrected locally. Vendored dependencies support the network-free build.

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

The selfcheck uses a short halted guest. Its flat proof size and verification timings settle only those executions. True-trace growth remains a separate measurement. Running verification from a directory without programs also leaves OS-enforced file-read denial to the external jail.

## Machine and proof construction

The [architecture contract](docs/ARCHITECTURE.md), [workload input/output rules](docs/WORKLOADS.md) and [plain-language glossary](glossary.md) provide the detailed interfaces and terms. Historical declarations should be read with the [current gap ledger](gaps.json).

The intended RV64I machine follows the commission's Harvard architecture: immutable public instructions and separate mutable byte-addressed data memory. Deterministic preprocessing expands the program into virtual instructions. BinaryRouter covers immediate and register shifts, their word variants, and byte, halfword and word stores. Guest sources and the exact seed/output ABI are preserved in the [previous full account](docs/handoff-before-20261031h.md) and [guest sources](guests/).

The active construction joins the dual SIMD R1CS and Virtual Spartan, BinaryTwist for registers/RAM/tape/state, BinaryRouter, BinaryShout, and MosaicPCS over Ligerito with ring switching. One early common witness commitment precedes reduction challenges and binds the key, geometry, public input/output and header. Spartan messages bind before dependent challenges. A shared-field adjacent-state argument authenticates neighboring states; its malicious splice regression is retained.

The verifier receives only a compact key, public instance and proof. It never receives the program. The intended succinct construction uses one Mosaic witness commitment and one evaluation argument, with ROM and initial-memory commitments in the key. Current virtual-segment handling still needs the paper's uncommitted consumer discharge. The separate ROM and initial-memory Ligerito openings also leave the literal single-evaluation-argument requirement open. Committing those segments does not establish that required reduction.

The exact requested instruction ceiling is now enforced and bound into the proof. An independent native truth table checks under-budget rejection, exact-boundary acceptance and changed-request rejection; the merged native controls also pass. This repair adds [eight proof bytes](artifacts/root-j/budget-byte-account/receipt.json). The existing Keccak and SHA-256 Merkle-path guests still exceed the prescribed 4,096-instruction check budget on known inputs. Their implementations need improvement; the instruction ceiling remains fixed.

## Security and dependencies

Actual PCS parameters are [149 queries at rate 1/8](magnetar.json). Exact integer arithmetic confirms [123.681 bits per partial level and 120.359 bits after a ten-level union](artifacts/root-h/parameter-receipt.json), conditional on the protocol premises. The register, RAM, scan, state and router paths now use full F256 challenges and codecs. Tape weighting and the complete active-support audit remain open. The inherited conservative field charge alone gives a [115.751-bit conditional bound](artifacts/root-h/parameter-receipt.json). Raising PCS queries cannot repair a missing binding or a field mismatch.

Open obligations include actual field/point/weight/codec lifts, Virtual Spartan consumer discharge, BinaryShout's complete exact-one refinement, and a concrete Fiat–Shamir theorem with all losses and its adversary regime. Per-round parameter arithmetic supplies no complete security certificate. SHA-256 remains the standard digest across transcripts and Merkle commitments; no trusted setup, curve, lattice or algebraic digest is introduced.

The [library ledger](docs/library-choices.md) preserves licences, vendored RustCrypto SHA-256 and Rayon choices, measured field alternatives and basis compatibility. Native hardware execution on ARM remains unmeasured. Inherited QEMU evidence is retained. Fresh independent references now include [72 output cases with Geth](docs/reference-evm-j.md) and [105 output and instruction-count cases with Jolt](docs/reference-jolt-j.md). Their explicit ABI adapters and exact source/input receipts are retained for external review; they supply execution comparisons rather than proof-security certificates.

## Measurements and next decision

The prover-rate team owns the [new exact-release, true-trace stage profile at 2^20](review/plan.md), with wall/CPU/RSS/work/parallelism beside the paper cost model. The [historical diagnostic profile](work/prover-rate/stage-profile.md) predates current repairs. Its source and hardware must stay distinct from new measurements. The proof-size team is binding the inherited anatomy to its exact source and workload. Verify-growth retains the Route A tensor-basis candidate and tests paired true traces with honest and rejection controls.

The [bound pre-field-repair release profile](work/prover-rate/current-release-j.md) completed at [2^20: 447.895 seconds, 1579.820 CPU seconds, 6.529 GiB peak RSS and 914816 bytes](work/prover-rate/current-release-j.md). Virtual Spartan, tape, PCS and RAM occupy two-thirds of elapsed time. The later field and Shout repairs pass the native gate; their matched small proof changes from [479248 to 473348 bytes](artifacts/root-j/field-shout-byte-account/receipt.json). Their current [2^20 and 2^22 metrics remain **UNKNOWN pending remeasurement**](review/plan.md). The paper bar remains [7.2–8.7 million cycles/s, about 599 KiB, and 11–13 ms](https://eprint.iacr.org/2026/2423) at its stated workload, scale and hardware. No cross-machine normalization or new speedup is claimed. The historical 1.92x-per-doubling calculation and roughly 1000x diagnosis retain their attribution caveats; referee dispute `c309bb08b9af` stays open.

The [current dependency plan](review/plan.md) assigns concurrent teams to proving speed, proof size and verifier growth, each with three workers planned. Actual admissions remain pending. Root owns the noninteractive theorem and integration. The [previous registration](review/registration-20261031j.md) and [previous account](docs/handoff-before-20261031h.md) preserve the earlier work.
