# Magnetar Rust — 20261031g handoff

The Rust prover builds and its inherited binding repairs reproduce, but the deliverable is **not SOLVED**. The required 120-bit end-to-end bound remains unestablished. The manifest declares0 established bits, target 120, with actual PCS parameters149 queries at rate1/8 unchanged. [gaps.json](gaps.json) and [current security gate](docs/SOUNDNESS-CURRENT.md) retain the required field, virtual-segment, Shout, cycle-budget and noninteractive-theorem gaps. No performance optimization has been promoted in this run.

This run starts at948144a2d4f84455742c330318a9c770932569dc. It continues the checked early-commitment, message-binding and adjacent-state repairs; it does not restart from the older22a baseline. [Previous full handoff](docs/handoff-before-20261031g.md) preserves inherited evidence and its caveats. The [dependency plan](review/plan.md) inventories all 40 claims, 36 required, and puts invalidating premises before engine choices, acceptance and tuning.

## Reproduced on the current source

Root sandbox534c37f340e4: Intel i9-9900K @ 3.60GHz, 8 CPU cgroup quota, 16 GiB memory limit, Rust 1.90.0. Release settings are opt-level3, thin LTO, 4 codegen units and panic abort. Dependencies are vendored; build from the repository directory so Cargo reads its .cargo/config.toml. The ambient Cargo cache has an unrelated registry replacement; invoking --manifest-path from the parent directory misses the repository configuration.

```sh
cargo build --release --offline --locked
GUEST_ELF="$PWD/guests/fibonacci.elf" bash scripts/selfcheck.sh
python3 scripts/check-current-binding.py --out artifacts/recheck-binding --seed 0b0746ef2d8f4ec170dab83f29239154118d2a8c76291025ae7c7ef8f10a6071
python3 scripts/reference-fips.py --out artifacts/recheck-fips.json
```

The offline locked build passes. Selfcheck reports 14 passed, 0 failed, 0 skipped: honest acceptance, 155-byte key, program-free working directory, 16 one-byte mutations, changed output, wrong key and its short-guest probes. That guest halts early; its 1.0x proof-size ratio and 71→97 ms verification do **not** establish true-trace growth or a paper-scale rate. This directory separation is not an OS-enforced file-read denial jail.

The stronger native test accepts an honest proof, rejects the previously accepted impossible 0*0=1 library relation, and rejects a coordinated 65-byte polynomial modification computed from the current complete prefix and honest-message challenge. The modified message changes the challenge; rejection occurs at VS RoundSumMismatch. The sampled short-guest proof is 479240 B, not a 2^20 proof-size result. [Build/check receipt](artifacts/root-g/baseline-receipt.json) and [native binding receipt](artifacts/root-g/current-binding/receipt.json) bind exact commands, seed, source and native binary hashes. FIPS guest-output checks pass 34/34; their large execution budget does not settle the separate 4096-cycle contract, proof soundness or independent ISA agreement.

## Semantics and construction

The intended machine proves RV64I fetch/decode/execute under Harvard memory: immutable public instructions and separate mutable data. Preprocessing expands the program deterministically into a micro-PC bytecode table. Router coverage includes register/immediate shifts and word variants, plus byte/halfword/word stores. The commission's base-ISA, alignment and ECALL rules remain the target. **Current CLI semantics still differ:** the prover can extend a requested budget, and the C3 verifier ignores a positive requested cycle count. Zero-seed keccak retires 7038 instructions and Merkle 32653; neither fits 4096. The verify-growth team owns faithful repair or an evidence-based dispute; no floor reinterpretation is accepted as a resolution.

The active construction includes binary/field SIMD R1CS and Virtual Spartan, BinaryTwist registers/RAM/tape/state, BinaryRouter shifts/stores, BinaryShout and MosaicPCS with ring switching and Ligerito. A common witness commitment is prepared before reduction challenges. It binds the full key, PCS geometry, input, output and header. Spartan outer/inner messages and terminals bind before dependent challenges. The adjacent-state argument authenticates StateIn/StateOut against that early commitment; the XOR-preserving splice regression remains part of the gate.

One Mosaic witness commitment and one evaluation argument are intended, with ROM/RAM0 preprocess commitments/openings. The source-faithful construction must leave virtual witness segments uncommitted and discharge their claims through the owning reductions. Current code still commits those segments and uses fresh memory priors; this remains a required gap. The verifier holds only the 155-byte key, public instance and proof, not the program.

## Security and external checks

The PCS unique-decoding calculation is 123.681174785095bits per partial level for S149/rho1/8; a ten-level union gives 120.359246690208bits. These are conditional calculations, not a full proof certificate. The active memory/router/state weights include GF(2^128), despite the intended GF(2^256) reduction ledger. The inherited conservative 4866/2^128 charge gives only a 115.751-bit bound before other terms. Proof-size workers are lifting actual points, weights and codecs through the shared F256 primitive, with exact byte accounting. Shout's complete exact-one refinement needs an independent multi-hot argument. The noninteractive loss theorem must identify its premises, adversary/query regime and every loss; an unnamed additiveQROM allowance is insufficient.

Fiat–Shamir and Merkle hashing use standard SHA-256. No trusted setup, curve, lattice or algebraic hash dependency is introduced. [Library choices](docs/library-choices.md) record vendored RustCrypto SHA-256/Rayon, licences, measured custom-field alternatives and basis incompatibilities. No new library win is claimed. x86_64 runs here; aarch64 silicon execution remains unmeasured.

Inherited QEMU 10.0.13 evidence covers 15 unchanged ELFs/105 guest rows plus 385 generated-instruction comparisons and 6 damaged-report canaries. It does not replace private-check agreement or a universal proof of semantics. Fresh realEVM and second-zkVM reference evidence remain required and open. The outside claims-auditor and the withheld check have not accepted this run. SOLVED requires every required claim with no open gap.

## Measurement and paper bar

The inherited diagnostic profile at source 9a945f6 measured true padded T=1048576, 732652 retired instructions, 625.462636s wall, 2705.859327s CPU, 6215484KiB lifetime peak and 912812 B proof on an i9-9900K/8 CPU-quota sandbox. It predates the repaired current source and is not a 120-bit result. VS 203.222 s and output tape 148.912 s account for 56.3% of wall. Their sampled stage CPU/RSS have nominal 20 ms sampling uncertainty; exact continuous per-stage peaks remain unknown.

The [prover-rate team](work/prover-rate/state.md) is publishing a new exact-release 2^20 profile beside the paper cost model, with binaries, ELF, seed, command, work and parallelism. Pending 9882a679 measurements from the previous run have no inherited completion receipt. The [proof-size team](work/proof-size/state.md) is binding 25b's roughly 934 KiB anatomy/~595 KB Mosaic opening to its source/workload before comparing bytes. The [verify-growth team](work/verify-growth/state.md) preserves 22a Route A and its measurement caveats while testing true 2^12→2^20 growth against 8x with honest and hostile controls.

Historical rc3 Cargo source is opt-level 3. The 1.216→4.482s sweep spans two doublings, giving 1.919858 per true doubling; missing binary/host binding prevents attributing it to exact 22a rc3. The roughly 1000x diagnosis remains unbound. Referee dispute c309bb08b9af stays open. No cross-hardware ratio is presented as a causal speedup.

The bar remains 7.2–8.7million cycles/s, about 599 KiB, 11–13ms verification and about 6 GiB at 2^22 on 12 M4 Max performance cores, median 3 after warm-up. Hardware/reference anchors and outside-cryptographer approval are provisional. The existing 2^20–2^22 historical ladder is retained as historical evidence; new 2^20–2^24 rows must report failures/timeouts/unknowns honestly. Dominant-stage redesign follows correctness clearance; micro-kernels remain deferred.

All three gap leads started in this first turn through Runtime, each with three independent sandbox workers being admitted sequentially. All use the mounted Codex gpt-6.1-sol/xhigh/subscription profile and canonical be-ambitious/research-director/profile-authoring skills. Root alone monitors and integrates. Actual tree receipts, team counts, admissions and open blockers accompany each candidate; a target count is never called a live count. A separate noninteractive-security engineer advances the theorem dependency. [Approach ledger](approaches.md) records ownership and the next decisive experiment.
