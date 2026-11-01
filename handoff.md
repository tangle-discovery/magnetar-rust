# Magnetar Rust: continue as a research prototype

**Keep Magnetar as a research prototype. Before adopting it, require the missing security arguments, proof checks covering all allowed program behavior and an independent correctness pass.** In parallel, measure the current proof generator stage by stage and rebuild its most expensive stages using the paper’s methods. [Plan and owners](review/plan.md).

**Confidence is high in this recommendation; eventual success remains uncertain.** Working examples and checks that reject changed proofs support continued engineering. The team still needs to justify a mathematical limit on accepting an invalid proof across the complete system. It records [0 established security bits against a target of 120](magnetar.json.md). The bit count expresses the strength of a justified security guarantee. Zero reports missing assurance; the intended limit remains unproved. [Current assessment](docs/SOUNDNESS-CURRENT.md).

**Reconsider adoption when** all required execution and proof-method checks pass; the complete security argument is established; the exact delivered build passes independent correctness checks; and its measured proving cost, proof size, verification time and memory suit your workloads and machine. Two required programs still exceed the fixed [4,096-instruction budget](gaps.json.md). Current measurements for long executions after the latest changes to the proof generator remain **UNKNOWN**. [Acceptance and measurement requirements](review/plan.md).

Magnetar aims to let someone check a program’s execution from a compact proof and a small key identifying the program, without receiving or rerunning the program. The missing guarantees currently prevent relying on that result. [Construction and limits](docs/SOUNDNESS-CURRENT.md).

Next, the proving team measures and rebuilds the expensive proof stages. The proof-size team accounts for every proof byte and repairs the proof check for a program’s output length. The verifier team measures checking costs as executions grow and repairs the over-budget programs. The lead engineer repairs checks for all allowed memory locations, completes the mathematical security argument and integrates independently checked changes. The plan calls for these teams to work concurrently; actual staffing requires a separate count. [Responsibilities](review/plan.md).

The latest retained independent correctness result is a **failure**: a required program did not finish within the allowed instruction count. It supplies no performance result. Delivery acceptance and paper performance targets remain open. [Retained verdict and scope](docs/SOUNDNESS-CURRENT.md).

For the next engineering decision, require completed measurements tied to the exact source, compiled program, input and machine. Use programs with long executions when measuring large proofs. Earlier measurements help choose what to rebuild; their costs belong to their recorded version. Each integrated change needs fresh valid-proof and changed-proof checks before its results can support adoption. [Measurement and integration rules](review/plan.md).

The continuation started from source `c69deb1`; the current ECALL component repair is integrated as `95603f8`, with an exact profile at `fd909ff`. Measurement rows below name their own earlier source and host; they supply diagnostics for the next rebuild. [Continuation plan](review/plan.md).

| Required repair | Evidence so far and what remains |
|---|---|
| Virtual Spartan | Current proofs commit intermediate virtual segments. The paper requires checking those values through the arguments that produce them, without those commitments. That construction remains open. [Assessment](docs/SOUNDNESS-CURRENT.md). |
| MosaicPCS and Ligerito | The final proof value is now checked against previously fixed data. Witness, program and initial-memory checks share one authenticated fold and one terminal proof. The extension still needs a complete extraction and composition argument. [Terminal repair](docs/noninteractive-security-d.md), [joint construction](docs/jointpcs-profile-d.md). |
| Full execution rules | The full-width ECALL a1 read and exact output lengths 1..8 now have an integrated component proof. Architectural memory-address binding and complete composition remain open. [Repair and checks](docs/ecall-authentication-e.md). [Declared gaps](gaps.json.md). |
| Complete security | Active arithmetic, every reduction’s error, binding, extraction and Fiat–Shamir losses must fit one justified guarantee. Component calculations leave this unresolved. [Compiler premises](docs/noninteractive-security-c.md). |
| Required guests | Keccak and SHA-256 Merkle-path need faithful implementations within the unchanged instruction ceiling. Existing over-budget runs establish a gap, without establishing impossibility. [Guest evidence](gaps.json.md). |

The RAM worker additionally reports that register/RAM address-bit checks lack links to execution columns, and is constructing a binder. This is a source finding awaiting integration and review, alongside the address-width repair. [Worker’s source account](artifacts/prover-rate/e/ram/seams.md).

The intended RV64I machine uses public immutable instructions and separate mutable data memory. Virtual expansion is fixed by the program. BinaryRouter covers shifts, word variants and subword stores. BinaryTwist checks register/memory consistency; BinaryShout checks instruction lookup. The remaining gaps limit the full-machine claim. [Source assessment](docs/SOUNDNESS-CURRENT.md), [terms](glossary.md).

All proving challenges and Merkle commitments use SHA-256; the source introduces no trusted setup, curve, lattice or algebraic digest. Actual proximity parameters are [149 queries at rate 1/8](magnetar.json.md). Their conditional calculation yields [123.681 bits per level and 120.359 bits after a ten-level union](review/plan.md). Those numbers depend on protocol premises still being proved; they supply no complete-system certificate. [Security audit](docs/noninteractive-security-c.md).

| Reproducible diagnostic | Exact scope and result |
|---|---|
| Pre-A1 baseline, root build `8447f9c` | [65,536 rows, 46,057 retired instructions; 47.555136 s elapsed, 149.472938 CPU s, 1,592,336 KiB kernel peak RSS, 957,404-byte proof and 155-byte key](docs/prover-profile-e.md). Production crates match `c69deb1`; [Rust 1.90.0](docs/prover-profile-e.md). Root Sandbox `sandbox-75873d473fb4`, Intel Core i7-8700, [eight-CPU quota and 16 GiB limit](docs/prover-profile-e.md). Separate host/build from the earlier AMD measurements and the [lead’s Rust 1.93 experiment](docs/prover-profile-e.md); no timing gain is credited across them. |
| Current A1 build `fd909ff` | [65,536 rows, 46,057 retired; 63.212517 s elapsed, 153.268296 CPU s, 1,594,112 KiB peak RSS, 960,668-byte proof and 155-byte key](docs/prover-profile-e.md). Same root machine, compiler, ELF and seed as the baseline; one observation each, no causal speed claim. |
| Packed Spartan, source `2b2a9087` | [65,536 rows, 46,057 retired instructions; 53.913059 s elapsed, 99.347700 CPU s, 1,592,208 KiB peak RSS, 957,404-byte proof and 155-byte key](docs/packed-spartan-root-d.md). Host `947a2fce6346`, AMD EPYC-Genoa, eight-CPU quota, [16 GiB limit](docs/packed-spartan-root-d.md). One run; scheduling varied substantially. |
| Tape contraction, source `61bb34e1` | [One serial pair using the same executable, guest and input: tape sampled CPU 15.74 → 0.57 s, identical 957,404-byte proof](docs/tape-construction-root-d.md). Same root host and quota as above. This supports a local construction reduction, with no paper-scale speed claim. |
| Earlier terminal repair, source `3b2c937` | [1,048,576 rows, 732,652 retired instructions; 521.621353 s elapsed, 2,074.361523 CPU s, 6,842,108 KiB peak RSS and 1,111,412-byte proof](docs/prover-profile-d-repaired.md). Proving host `a7dfd162253e`, AMD EPYC-Genoa, eight-CPU quota, [16 GiB limit](docs/prover-profile-d-repaired.md). Predates the joint and packed constructions. |
| Verification of that earlier proof | [72.878 ms median elapsed, 72.603 ms median CPU, 16,864 KiB maximum RSS](docs/prover-profile-d-repaired.md), measured separately on root host `947a2fce6346`, with one warmup and three trials. Includes process startup and parsing; an access-denial canary excludes the guest program. |
| Current long-execution costs | [Proving rate, proof bytes, verification time and peak memory at 2^20 and 2^22 rows remain UNKNOWN for the latest construction](docs/SOUNDNESS-CURRENT.md). Prior versions retain their own measurements. |

The new root build passes [589 workspace tests, native honest-proof controls and changed-proof/output/key/request rejection, plus the hash-output references](docs/prover-profile-e.md). Its proof bytes agree with the independent proof-size control. This corroborates bytes and working checks while the complete security argument remains open. The exact root build’s [2^20 and 2^22 measurements remain UNKNOWN](docs/prover-profile-e.md).

Its largest sampled core costs are Virtual Spartan, instruction lookup, PCS, RAM, preparation, registers and shifts. Each exceeds the paper’s entire prover budget. Total cost is [2,280.776 core microseconds per row against a 1.667-microsecond whole-prover budget](docs/prover-profile-e.md). Use the [full stage table](docs/prover-profile-e.md) to choose construction repairs. Stage CPU and RSS are sampled; lifetime CPU and peak RSS use kernel counters. These are diagnostic costs on the named machine, with security premises still open.

The packed source passed [588 workspace tests and fresh native build, honest-proof, changed-statement and hash-output controls](docs/packed-spartan-root-d.md). Its complete proof matches its predecessor byte for byte on the measured workload. These checks preserve useful working behavior while the required premises remain open. The terminal and joint repairs increased proof size in their own matched controls. [Terminal cost](docs/prover-profile-d-repaired.md), [joint cost](docs/jointpcs-profile-d.md).

Keccak’s latest documented guest retires [4,712 instructions, 616 above the ceiling](docs/keccak4712-d.md). Its rebuilt bytes, reference outputs and larger-budget proof controls agree. The earlier Merkle-path guest retires [32,651–32,653 instructions](gaps.json.md). Passing output comparisons at a larger budget leaves the required strict-budget fit open.

The paper target remains [7.2 million cycles/s and about 599 KiB, on 12 M4 Max performance cores](review/plan.md). Its whole-prover CPU budget is [12 / 7.2 million = 1.667 microseconds per cycle](review/plan.md). The plan requires a fresh source-bound stage profile before choosing the next rebuild. Different hardware, halted padding and unfinished security premises prevent claiming paper parity from these diagnostics. Count executed instructions separately from trace rows; raising a short program’s limit adds padding. [Measurement limits](docs/prover-profile-d-repaired.md).

Dependencies are vendored for offline builds. The [library ledger](docs/library-choices.md) records RustCrypto SHA-256 and Rayon, custom field/PCS/transcript choices, alternatives and licence caveats. Independent [Geth](docs/reference-evm-j.md) and [Jolt](docs/reference-jolt-j.md) comparisons support their recorded output cases. Native ARM measurements remain open in the [platform account](docs/handoff-before-20261031h.md).

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

Reproduce with each receipt’s source, binary, guest, input and host bindings. New integration requires fresh controls and independent acceptance. [Release rules](review/plan.md).
