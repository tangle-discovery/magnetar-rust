# Magnetar Rust

The inherited binding repairs reproduce on the current source. **Adoption remains blocked by required soundness and execution-budget gaps.** The target is 120 bits. The current full-system declaration stays at [0 established bits](magnetar.json), pending a valid derivation. The [gap ledger](gaps.json) and [security gate](docs/SOUNDNESS-CURRENT.md) name the unresolved obligations. The withheld check has yet to accept this run.

## Reproduced baseline

The offline locked release build passed on source `1333707`. The existing native selfcheck passed [14 checks with no skips](artifacts/root-h/gate-1.log). Honest verification succeeds; changed output, wrong key and sampled byte flips reject. The stronger native control rejects an impossible algebraic relation and a coordinated polynomial mutation built from the current prefix and honest message challenge. FIPS guest-output checks passed [34 cases](artifacts/root-h/fips.json). The [receipt](artifacts/root-h/gates-receipt.json) records commands, source, executable digests and hardware.

This host is an AMD EPYC-Genoa sandbox with an [8-CPU quota and 16 GiB memory limit](artifacts/root-h/gates-receipt.json), using Rust 1.90.0. Release settings remain opt-level 3, thin LTO and four codegen units. A missing compiler and stale `sccache` environment setting were corrected locally. Vendored dependencies support the network-free build.

```sh
cargo build --release --offline --locked
GUEST_ELF="$PWD/guests/fibonacci.elf" bash scripts/selfcheck.sh
python3 scripts/check-current-binding.py --out artifacts/recheck-binding
python3 scripts/reference-fips.py --out artifacts/recheck-fips.json
python3 artifacts/root-h/check-parameters.py
```

The selfcheck uses a short halted guest. Its flat proof size and verification timings settle only those executions. True-trace growth remains a separate measurement. Running verification from a directory without programs also leaves OS-enforced file-read denial to the external jail.

## Machine and proof construction

The intended RV64I machine follows the commission's Harvard architecture: immutable public instructions and separate mutable byte-addressed data memory. Deterministic preprocessing expands the program into virtual instructions. BinaryRouter covers immediate and register shifts, their word variants, and byte, halfword and word stores. Guest sources and the exact seed/output ABI are preserved in the [previous full account](docs/handoff-before-20261031h.md) and [guest sources](guests/).

The active construction joins the dual SIMD R1CS and Virtual Spartan, BinaryTwist for registers/RAM/tape/state, BinaryRouter, BinaryShout, and MosaicPCS over Ligerito with ring switching. One early common witness commitment precedes reduction challenges and binds the key, geometry, public input/output and header. Spartan messages bind before dependent challenges. A shared-field adjacent-state argument authenticates neighboring states; its malicious splice regression is retained.

The verifier receives only a compact key, public instance and proof. It never receives the program. The intended succinct construction uses one Mosaic witness commitment and one evaluation argument, with ROM and initial-memory commitments in the key. Current virtual-segment handling still needs the paper's uncommitted consumer discharge. Committing those segments does not establish that required reduction.

The CLI also still permits adaptive extension beyond a requested execution budget, and positive verifier cycle counts are insufficiently enforced. Those are open semantic defects. The verify-growth team owns strict budget repair and the separate guest-cost conflict; the commission's ceiling remains fixed.

## Security and dependencies

Actual PCS parameters are [149 queries at rate 1/8](magnetar.json). Exact integer arithmetic confirms [123.681 bits per partial level and 120.359 bits after a ten-level union](artifacts/root-h/parameter-receipt.json), conditional on the protocol premises. Active F128 points and weights contradict earlier blanket F256 pricing. The inherited conservative field charge alone gives a [115.751-bit conditional bound](artifacts/root-h/parameter-receipt.json). Raising PCS queries cannot repair a missing binding or a field mismatch.

Open obligations include actual field/point/weight/codec lifts, Virtual Spartan consumer discharge, BinaryShout's complete exact-one refinement, and a concrete Fiat–Shamir theorem with all losses and its adversary regime. Per-round parameter arithmetic supplies no complete security certificate. SHA-256 remains the standard digest across transcripts and Merkle commitments; no trusted setup, curve, lattice or algebraic digest is introduced.

The [library ledger](docs/library-choices.md) preserves licences, vendored RustCrypto SHA-256 and Rayon choices, measured field alternatives and basis compatibility. Hardware execution on aarch64 remains unmeasured. Inherited QEMU evidence is retained; fresh real-EVM and second-zkVM references remain required.

## Measurements and next decision

The prover-rate team owns the first exact-release, true-trace stage profile at 2^20, with wall/CPU/RSS/work/parallelism beside the paper cost model. The [historical diagnostic profile](work/prover-rate/stage-profile.md) predates current repairs. Its source and hardware must stay distinct from new measurements. The proof-size team is binding the inherited anatomy to its exact source and workload. Verify-growth retains the Route A tensor-basis candidate and tests paired true traces with honest and rejection controls.

Current 2^20 and 2^22 release measurements are **UNKNOWN pending those runs**. The paper bar remains [7.2–8.7 million cycles/s, about 599 KiB, and 11–13 ms](https://eprint.iacr.org/2026/2423) at its stated workload, scale and hardware. No cross-machine normalization or new speedup is claimed. The historical 1.92x-per-doubling calculation and roughly 1000x diagnosis retain their attribution caveats; referee dispute `c309bb08b9af` stays open.

All three gap leads started together in this run, each assigned three independent sandbox workers using Codex gpt-6.1-sol/xhigh subscriptions and canonical skills. A separate engineer owns the noninteractive theorem. Actual admitted nodes and sandbox receipts accompany each candidate. Soundness and correctness gate dominant-stage redesign; micro-kernels follow the resulting measured bottlenecks. The [dependency plan](review/plan.md), [registration](review/registration-20261031h.md) and [previous account](docs/handoff-before-20261031h.md) preserve the open work.
