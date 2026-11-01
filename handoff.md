# Magnetar: finish security and program repairs; measure before redesign

**Keep Magnetar as research code. Finish the remaining security work and repair the two programs that exceed the fixed instruction limit. In parallel, measure how much time and memory each proving step takes on the current release. Use that evidence to choose the major redesign.** This is the work order in the [engineering plan](review/plan.md).

Magnetar aims to produce a compact proof that lets someone check a program's execution without receiving or rerunning the program. Whether engineers can build on it depends on correctness, a complete security argument, and measured costs. Those decisions remain open in the [current release](release/rc3.md).

The latest repair fixes how the program identity, input and claimed output are read and checked. It also requires the input to have exactly the specified length. Independent tests pass, including checks that deliberately supply invalid statements. These results support keeping the repair. A complete mathematical argument for the security of the whole system is still [missing](docs/noninteractive-security-a.md).

**Confidence is high in this work order; confidence in eventual security and speed remains limited.** Passing examples and rejection tests give evidence about the paths they exercise. The unfinished proof steps and the requester’s correctness check remain open. The current release's costs on long executions are [UNKNOWN](work/prover-rate/run-a.md).

**What changes the decision:** finish the missing proof steps, support a complete argument meeting the required [120-bit security level](docs/noninteractive-security-a.md), make both programs fit the unchanged limit, and pass the outside correctness check. Those results would support building on the implementation. Independently reproduced measurements of that repaired version would identify where performance work should start. [Required evidence](review/plan.md).

The next steps have [named owners](review/plan.md):

- **Proving team:** bring the proof system into line with the paper and publish the time and memory taken by each proving step.
- **Proof-size team:** finish checking how program input, output and executed instructions are included in the proof.
- **Verifier team:** make both over-budget programs finish within [4,096 instructions](gaps.json), meaning that many executed program steps; measure the cost of checking genuinely longer executions.
- **Coordinating engineer:** integrate independently checked repairs and complete the security argument, including every remaining source of error.

Keep older timings attached to the version and program that produced them. A short program allowed a large instruction limit remains a short execution. The teams' [retained long-run results](work/verify-growth/recovery-a-growth.md) still need recovery before they can establish current costs. Only completed measurements can establish a speedup.


## Evidence and detail

The [current candidate](release/rc3.md) retains the production protocol and JSON/input repair from the preceding release. Its outside correctness gate remains blocked by the Keccak program’s failure to halt within the fixed instruction ceiling. A source-bound partial security audit remains separate from a complete theorem. Its cryptographic files retain the regime audited in [the security report](docs/noninteractive-security-a.md). Historical results below keep their original source and workload. Current large-trace metrics and the actual live box count remain UNKNOWN; requested capacity and admission receipts are separate from observed execution.

## Reproduced baseline

The current JSON/input repair passes [560 workspace checks, 34 native controls and 1,037 JSON grammar comparisons](release/rc2.md). The merged release also passes [14 native selfchecks and 34 FIPS cases](release/rc2.md). With the exact same seed, ELF and [8,192-instruction request, the proof remains byte-identical at 473,348 bytes](release/rc2.md), a zero-byte change on that short workload. This is correctness evidence and a matched size check, not a new large-trace benchmark or security certificate. [Independent command receipt](artifacts/root-a/public-binding/receipt.json).

The offline locked release build passed on source `a72a28c`, retaining the protocol code from `9d14b0f`. The native selfcheck passed [14 checks with no skips](artifacts/root-j/gate-1.log). Honest verification succeeds; changed output, wrong key and sampled byte flips reject. The stronger native control rejects an impossible algebraic relation and a coordinated polynomial mutation built from the current prefix and honest message challenge. FIPS guest-output checks passed [34 cases](artifacts/root-j/fips.json). The [receipt](artifacts/root-j/gates-receipt.json) records commands, source, executable digests and hardware.

That historical baseline used an AMD EPYC-Genoa sandbox with an [8-CPU quota and 16 GiB memory limit](artifacts/root-j/gates-receipt.json), using [Rust 1.90.0, opt-level 3, thin LTO and four codegen units](artifacts/root-j/gates-receipt.json). A missing compiler and stale `sccache` environment setting were corrected locally. Vendored dependencies support the network-free build.

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

That historical selfcheck uses a short halted guest. Its flat proof size and verification timings settle only those executions. True-trace growth remains a separate measurement. Running verification from a directory without programs also leaves OS-enforced file-read denial to the external jail.

## Machine and proof construction

The [architecture contract](docs/ARCHITECTURE.md), [workload input/output rules](docs/WORKLOADS.md) and [plain-language glossary](glossary.md) provide the detailed interfaces and terms. Historical declarations should be read with the [current gap ledger](gaps.json).

The intended RV64I machine follows the commission's Harvard architecture: immutable public instructions and separate mutable byte-addressed data memory. Deterministic preprocessing expands the program into virtual instructions. BinaryRouter covers immediate and register shifts, their word variants, and byte, halfword and word stores. Guest sources and the exact seed/output ABI are preserved in the [previous full account](docs/handoff-before-20261031h.md) and [guest sources](guests/).

The active construction joins the dual SIMD R1CS and Virtual Spartan, BinaryTwist for registers/RAM/tape/state, BinaryRouter, BinaryShout, and MosaicPCS over Ligerito with ring switching. One early common witness commitment precedes reduction challenges and binds the key, geometry, public input/output and header. Spartan messages bind before dependent challenges. A shared-field adjacent-state argument authenticates neighboring states; its malicious splice regression is retained.

The verifier receives only a compact key, public instance and proof. It never receives the program. The intended succinct construction uses one Mosaic witness commitment and one evaluation argument, with ROM and initial-memory commitments in the key. Current virtual-segment handling still needs the paper's uncommitted consumer discharge. The separate ROM and initial-memory Ligerito openings also leave the literal single-evaluation-argument requirement open. Committing those segments does not establish that required reduction.

The exact requested instruction ceiling is now enforced and bound into the proof. An independent native truth table checks under-budget rejection, exact-boundary acceptance and changed-request rejection; the merged native controls also pass. This repair adds [eight proof bytes](artifacts/root-j/budget-byte-account/receipt.json). The existing Keccak and SHA-256 Merkle-path guests still exceed the prescribed 4,096-instruction check budget on known inputs. Their implementations need improvement; the instruction ceiling remains fixed.

## Security and dependencies

Actual PCS parameters are [149 queries at rate 1/8](magnetar.json). Exact integer arithmetic confirms [123.681 bits per partial level and 120.359 bits after a ten-level union](docs/noninteractive-security-a.md), conditional on the protocol premises. The register, RAM, scan, state and router paths use full F256 challenges and codecs; tape fresh weighting points still use F128. The source-derived tape charge is [309/2^128, or 119.7285 conditional bits, at logT=20, logOutput=20 and tapeAlloc=7](docs/noninteractive-security-a.md). It excludes the remaining reductions, PCS and noninteractive losses and fails to certify the target. It supplies neither an attack nor an impossibility result. Raising PCS queries cannot repair a missing binding or a field mismatch.

Root independently reran the partial ledger and its [19 negative controls](gaps.json). The normal command reports `AUDIT_PASS; FULL_SYSTEM_OPEN`; adding `--require-full` exits nonzero while whole-system certification remains open. These outcomes are deliberate and [leave the manifest at zero](work/noninteractive-a.md). The next dependency is a source-compatible knowledge/extraction theorem with explicit adversary-query limits and a mapping of the actual transcript and PCS interfaces.

Open obligations include actual field/point/weight/codec lifts, Virtual Spartan consumer discharge, BinaryShout's complete exact-one refinement, and a concrete Fiat–Shamir theorem with all losses and its adversary regime. Per-round parameter arithmetic supplies no complete security certificate. SHA-256 remains the standard digest across transcripts and Merkle commitments; no trusted setup, curve, lattice or algebraic digest is introduced.

The [library ledger](docs/library-choices.md) preserves licences, vendored RustCrypto SHA-256 and Rayon choices, measured field alternatives and basis compatibility. Native hardware execution on ARM remains unmeasured. Inherited QEMU evidence is retained. Fresh independent references now include [72 output cases with Geth](docs/reference-evm-j.md) and [105 output and instruction-count cases with Jolt](docs/reference-jolt-j.md). Their explicit ABI adapters and exact source/input receipts are retained for external review; they supply execution comparisons rather than proof-security certificates.

## Measurements and next decision

The latest release adds an independently checked byte anatomy for the production baseline: [905,316 total proof bytes, including 566,152 Mosaic bytes, at 1,048,576 padded rows and 732,652 executed instructions](release/rc3.md). This result belongs to its recorded source and workload. It supplies byte accounting, while the complete current-release stage CPU/RSS profile remains UNKNOWN.

An isolated joint-PCS experiment also passes [565 tests with zero failures and two ignored tests, 14 selfchecks, binding/FIPS checks, five rejection controls and three kernel file-read denials](release/rc3.md). On its matched small workload the proof grows from [457,220 to 535,308 bytes](release/rc3.md). The experiment remains outside production pending security, extraction and intermediate-value review. Those checks support further review; they supply no completed theorem or production size improvement.

The prover-rate team owns the [exact-release stage profile at 2^20](work/prover-rate/run-a.md), with wall/CPU/RSS/work/parallelism beside the paper cost model. Its completed small-trace calibration is supporting measurement work; the large-run result remains UNKNOWN pending native recovery. The [proof-size team's anatomy](work/proof-size/run-a.md) keeps short halted proofs separate from true large traces. [Verifier-growth recovery](work/verify-growth/recovery-a-growth.md) recovered the smaller proof, while the larger retained proof and paired growth result remain UNKNOWN. An admitted recovery worker or a finished agent session proves neither that the native measurement finished nor that its output was recovered.

The [bound pre-field-repair release profile](work/prover-rate/current-release-j.md) completed at [2^20: 447.895 seconds, 1579.820 CPU seconds, 6.529 GiB peak RSS and 914816 bytes](work/prover-rate/current-release-j.md). Virtual Spartan, tape, PCS and RAM occupy two-thirds of elapsed time. The later field and Shout repairs pass the native gate; their matched small proof changes from [479248 to 473348 bytes](artifacts/root-j/field-shout-byte-account/receipt.json). Their current [2^20 and 2^22 metrics remain **UNKNOWN pending remeasurement**](review/plan.md). The paper bar remains [7.2–8.7 million cycles/s, about 599 KiB, and 11–13 ms](https://eprint.iacr.org/2026/2423) at its stated workload, scale and hardware. No cross-machine normalization or new speedup is claimed. The historical 1.92x-per-doubling calculation and roughly 1000x diagnosis retain their attribution caveats; referee dispute `c309bb08b9af` stays open.

| Current release measurement | [2^20](review/plan.md) | [2^22](review/plan.md) |
|---|---|---|
| Proving rate and stage wall/CPU time | UNKNOWN | UNKNOWN |
| Proof bytes and verifying-key bytes for that workload | UNKNOWN | UNKNOWN |
| Verifier milliseconds and prover peak RSS | UNKNOWN | UNKNOWN |

The [dependency plan](review/plan.md) assigns concurrent proving-speed, proof-size and verifier-growth teams. Their reports distinguish admissions, actual native identities and missing output. Root owns monitoring, the noninteractive theorem, integration and outside acceptance. The [previous registration](review/registration-20261031j.md) and [previous account](docs/handoff-before-20261031h.md) preserve earlier work.

The [published staffing census](release/rc3.md) records nine in-flight descendants, including three gap-manager roles. Their working-worker counts were zero for proving speed, one for verifier growth, and two plus one queued for proof size. Physical live boxes remain UNKNOWN. This dated snapshot falls short of the requested parallel staffing; root owns recovery and resourcing.
