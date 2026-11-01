# Magnetar Rust

**Keep Magnetar as research code while we finish proof-security and execution-limit repairs.** Honest executions verify and the checked modifications reject, but these tests do not establish the required 120-bit security. Adoption remains blocked. The current declaration stays at [0 established bits](magnetar.json), pending a complete derivation.

The next decision is whether the repaired proof system is ready for performance redesign. That requires a valid security derivation, enforcement of the requested instruction budget, independent execution references, and acceptance by the withheld check. The [gap ledger](gaps.json) records those obligations. Three engineering teams are working concurrently on proving speed, proof bytes and verifier growth; their baseline measurements remain diagnostics until the security gate clears.

## Reproduced baseline

The offline locked release build passed on source `a72a28c`, retaining the protocol code from `9d14b0f`. The native selfcheck passed [14 checks with no skips](artifacts/root-j/gate-1.log). Honest verification succeeds; changed output, wrong key and sampled byte flips reject. The stronger native control rejects an impossible algebraic relation and a coordinated polynomial mutation built from the current prefix and honest message challenge. FIPS guest-output checks passed [34 cases](artifacts/root-j/fips.json). The [receipt](artifacts/root-j/gates-receipt.json) records commands, source, executable digests and hardware.

This host is an AMD EPYC-Genoa sandbox with an [8-CPU quota and 16 GiB memory limit](artifacts/root-j/gates-receipt.json), using Rust 1.90.0. Release settings remain opt-level 3, thin LTO and four codegen units. A missing compiler and stale `sccache` environment setting were corrected locally. Vendored dependencies support the network-free build.

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

The selfcheck uses a short halted guest. Its flat proof size and verification timings settle only those executions. True-trace growth remains a separate measurement. Running verification from a directory without programs also leaves OS-enforced file-read denial to the external jail.

## Machine and proof construction

The intended RV64I machine follows the commission's Harvard architecture: immutable public instructions and separate mutable byte-addressed data memory. Deterministic preprocessing expands the program into virtual instructions. BinaryRouter covers immediate and register shifts, their word variants, and byte, halfword and word stores. Guest sources and the exact seed/output ABI are preserved in the [previous full account](docs/handoff-before-20261031h.md) and [guest sources](guests/).

The active construction joins the dual SIMD R1CS and Virtual Spartan, BinaryTwist for registers/RAM/tape/state, BinaryRouter, BinaryShout, and MosaicPCS over Ligerito with ring switching. One early common witness commitment precedes reduction challenges and binds the key, geometry, public input/output and header. Spartan messages bind before dependent challenges. A shared-field adjacent-state argument authenticates neighboring states; its malicious splice regression is retained.

The verifier receives only a compact key, public instance and proof. It never receives the program. The intended succinct construction uses one Mosaic witness commitment and one evaluation argument, with ROM and initial-memory commitments in the key. Current virtual-segment handling still needs the paper's uncommitted consumer discharge. The separate ROM and initial-memory Ligerito openings also leave the literal single-evaluation-argument requirement open. Committing those segments does not establish that required reduction.

The exact requested instruction ceiling is now enforced and bound into the proof. An independent native truth table checks under-budget rejection, exact-boundary acceptance and changed-request rejection; the merged native controls also pass. This repair adds [eight proof bytes](artifacts/root-j/budget-byte-account/receipt.json). The existing Keccak and SHA-256 Merkle-path guests still exceed the prescribed 4,096-instruction check budget on known inputs. Their implementations need improvement; the instruction ceiling remains fixed.

## Security and dependencies

Actual PCS parameters are [149 queries at rate 1/8](magnetar.json). Exact integer arithmetic confirms [123.681 bits per partial level and 120.359 bits after a ten-level union](artifacts/root-h/parameter-receipt.json), conditional on the protocol premises. The register, RAM, scan, state and router paths now use full F256 challenges and codecs. Tape weighting and the complete active-support audit remain open. The inherited conservative field charge alone gives a [115.751-bit conditional bound](artifacts/root-h/parameter-receipt.json). Raising PCS queries cannot repair a missing binding or a field mismatch.

Open obligations include actual field/point/weight/codec lifts, Virtual Spartan consumer discharge, BinaryShout's complete exact-one refinement, and a concrete Fiat–Shamir theorem with all losses and its adversary regime. Per-round parameter arithmetic supplies no complete security certificate. SHA-256 remains the standard digest across transcripts and Merkle commitments; no trusted setup, curve, lattice or algebraic digest is introduced.

The [library ledger](docs/library-choices.md) preserves licences, vendored RustCrypto SHA-256 and Rayon choices, measured field alternatives and basis compatibility. Hardware execution on aarch64 remains unmeasured. Inherited QEMU evidence is retained. Fresh independent references now include [72 output cases with Geth](docs/reference-evm-j.md) and [105 output and instruction-count cases with Jolt](docs/reference-jolt-j.md). Their explicit ABI adapters and exact source/input receipts are retained for external review; they supply execution comparisons rather than proof-security certificates.

## Measurements and next decision

The prover-rate team owns the first exact-release, true-trace stage profile at 2^20, with wall/CPU/RSS/work/parallelism beside the paper cost model. The [historical diagnostic profile](work/prover-rate/stage-profile.md) predates current repairs. Its source and hardware must stay distinct from new measurements. The proof-size team is binding the inherited anatomy to its exact source and workload. Verify-growth retains the Route A tensor-basis candidate and tests paired true traces with honest and rejection controls.

The [bound pre-field-repair release profile](work/prover-rate/current-release-j.md) completed at 2^20: 447.895 seconds, 1579.820 CPU seconds, 6.529 GiB peak RSS and 914816 bytes. Virtual Spartan, tape, PCS and RAM occupy two-thirds of elapsed time. The later field and Shout repairs pass the native gate; their matched small proof changes from [479248 to 473348 bytes](artifacts/root-j/field-shout-byte-account/receipt.json). Their current 2^20 and 2^22 metrics remain **UNKNOWN pending remeasurement**. The paper bar remains [7.2–8.7 million cycles/s, about 599 KiB, and 11–13 ms](https://eprint.iacr.org/2026/2423) at its stated workload, scale and hardware. No cross-machine normalization or new speedup is claimed. The historical 1.92x-per-doubling calculation and roughly 1000x diagnosis retain their attribution caveats; referee dispute `c309bb08b9af` stays open.

All three gap leads started together in run j, each assigned three independent sandbox workers using Codex gpt-6.1-sol/xhigh subscriptions and canonical skills. A separate engineer owns the noninteractive theorem. Actual admitted nodes and sandbox receipts accompany each candidate; requested capacity is kept separate from observed execution. Soundness and correctness gate dominant-stage redesign; micro-kernels follow the resulting measured bottlenecks. The [dependency plan](review/plan.md), [current registration](review/registration-20261031j.md) and [previous account](docs/handoff-before-20261031h.md) preserve the open work.
