# Magnetar Rust — run 20261027f

This run continues main at `a19cd9f35a8602ae5b0e06485a71b82483afcb20`, containing Route A's tensor-basis implementation at `2adaf6dbf3970e26cab0708dea9020fa56364544`. The implementation preprocesses real RV64I ELFs, proves executions with Construction 3 and verifies using a compact key without reading the program. **This run is not yet SOLVED.** Complete claim review and real-trace performance measurements remain open; known gaps are in [gaps.json](gaps.json). The previous report is preserved verbatim as [historical evidence](docs/history/handoff-22a.md), including superseded numbers. The mounted 21c/rc125 account describes an earlier source again.

## Current checks

Root built the unchanged Rust source with `cargo build --release --offline --locked`, Rust 1.91.1, opt-level 3, thin LTO, four codegen units, panic=abort. Fresh build completed in 28.51 s. `bash scripts/selfcheck.sh` passed 14/14: honest proof, 155-byte key, program-free verifier directory, 16 sampled proof-byte flips rejected, changed output rejected and cross-key rejected. Its growth rows reuse a short execution trace at different flags; **they do not establish real 2^12-to-2^20 growth**. Workspace tests completed: 512 passed, 0 failed, 2 ignored across 57 test-result groups. The Lab verdict for this run is UNKNOWN.

A separate batch used one fresh random 32-byte seed per manifest guest: all 15 preprocess/prove/verify pipelines accepted. Eleven outputs matched the inherited independent commission-text Python models; that file lacks the four ERC20/EVM models. These comparisons do not replace the required NIST/revm-or-geth/Spike-or-QEMU/SP1-or-Jolt evidence. The native table below records flags separately from actual proof trace lengths.

Hardware is an allocated Tangle x86_64 sandbox: Intel Core i7-8700 @3.20GHz, eight online logical CPUs, CPU cgroup 800000/100000 (eight CPU equivalents), memory cgroup 16 GiB. It is not the paper's 12 M4 Max performance cores / 128 GiB. Native correctness timings overlapped test compilation and are contended observations, not controlled speed comparisons. Knowledge `review/artifacts/baseline-provenance.json.md` records binary hashes, rustc and hardware. Environment setup required writable home Rust caches and clearing an inherited absent sccache wrapper.

## Architecture and statement

Crate seams: `mfield` handles binary fields/SIMD; `mhash` handles SHA-256/Merkle/transcript; `mpoly`/`msumcheck` handle multilinears/sum-check; `mpcs` handles MosaicPCS/ring-switching/Ligerito/RS; `mspartan` handles BinarySpartan/Virtual Spartan; `mvm`/`marith`/`mmem` handle execution/virtual expansion/dual R1CS/memory/routing; `mprove` assembles the protocol and three native CLIs.

Construction 3 combines Virtual Spartan over two SIMD R1CS relations sharing a witness, BinaryTwist registers/RAM/tape plus tape-scan link, TwistState, BinaryRouter shifts/stores and BinaryShout fetched bytecode. One MosaicPCS commitment `cm_G` binds committed execution/auxiliary segments; batching and ring switching reduce their claims to one Ligerito evaluation argument. ROM and RAM0 are separate preprocess commitments in the key, opened per proof. Thus one execution-witness commitment/evaluation argument coexists with two openings of preprocessed data. Virtual segments are discharged by their arguments.

Harvard semantics use immutable executable segments and separate byte-addressed mutable data memory, ELF entry, zero registers except sp=0xfffff000, plain RV64I, aligned accesses and ECALLs 1/2/3/93. Program-only expansion fixes micro-PC bytecode. Shift routing includes SLL/SRL/SRA and SRLW/word variants; store routing selects byte/halfword/word/full lanes in 64-bit RAM. See [virtual ISA](docs/VIRTUAL-ISA.md), [memory arguments](docs/MMEM.md) and [exact required guest ABI](docs/guest-abi.md), including all 15 seed expansions, output bytes, token definitions and EVM bytecode. Guests have committed source and RV64I ELFs under `guests/`.

**Known cycle-budget discrepancy:** the commission requires successful halt within N retired RV64I cycles. Current `protocol3::run_guest_inner` doubles its micro-execution budget until halt and trims to the halted trace. The C3 verifier accepts any positive cycle flag without bounding proven retired count by it. Native keccak-f1600 retires 7038 and sha256-merkle-path 32651 at flag 4096. Earlier reports called this floor semantics; current code also imposes no verifier-side floor. Passing inherited checks does not resolve this contract issue. Root owns remediation/assessment without changing the commission. Dispute c309bb08b9af concerns a different per-doubling clause and remains open.

## Soundness and binding

Shipped parameters are S = 149, RS rate 1/8. Sum-check and host field challenges use GF(2^256), an Artin–Schreier extension of packed GF(2^128); witness/codeword data retain the fixed binary-field representation. The chronological [soundness ledger](docs/SOUNDNESS.md) contains superseded drafts as well as latest computations.

Under the proven unique-decoding query bound, error per query is 9/16. `scripts/audit-parameters.py` reads actual manifest/engine constants and compares the exact rational `L*(9/16)^149` with 2^-120. Per-level security is 123.681174785 bits; the ten-partial-level envelope gives 120.359246690 bits. Three levels give 122.096212284 bits: inherited passages reporting 120.70 for that same computation are arithmetic errors. Parameters/regime are unchanged. Three degraded-manifest canaries (mismatch, NaN declaration, overdeclaration) were rejected.

The inherited degree/round ledger charges Virtual Spartan, BinaryTwist identities/one-hotness/address virtualization, BinaryRouter shifts/stores, BinaryShout, batching and ring switching at the GF(2^256) scale. The memory/router/Shout subtotal was 7218 units of 2^-256; the EQM tape redesign raised it to 8877 (about 2^-243). At the extended PCS corner, batching/ring-switching/evaluation list 87/72/661 units of 2^-256. Exact initial/final-state and public-output folds rely on their commitment openings. These inherited reduction bounds need review against actual code.

The inherited claimed total uses a ROM/QROM Merkle framing and a different Fiat–Shamir loss treatment for field versus query terms; its weaker CR-only alternative is already disclosed. **The new script certifies the query union only. Full reduction, hash-binding model and Fiat–Shamir/QROM loss remain under independent review.** No typed120 declaration or honest/rejection battery supplies that proof. No conjectured proximity gap is permitted.

The 155-byte key commits to program/machine configuration/ROM/RAM0. The transcript binds key, public input/output and stage messages; verifier reconstructs relation shapes without the ELF. Host Fiat–Shamir/Merkle hashing uses SHA-256; Keccak is a guest workload. Active C3 intends no algebraic hash, curve, lattice or trusted setup. All source-to-claim mappings remain subject to the independent claims auditor.

## Paper-scale measurements

The required real 2^20 release stage profile (elapsed/process CPU, correctly defined peak RSS, work units, configured/achieved parallelism, paper cost model and source/binary/ELF/seed/trace/hardware receipt) is active under prover-rate and **not yet measured** here. Current 2^22/2^24 results are UNKNOWN. Dominant-stage redesigns precede micro-kernels and follow regime/correctness gates.

Inherited frozen 22a record at 2^18: 1104 cycles/s,844208B proof,46.46ms verify,6635724KiB peak RSS. Its separate 2^20 verifier probe reported 807.424 s proving,986520B proof,65.37ms verify, RSS unknown. These belong to the exact record source, not this sandbox; [RECORDS.md](RECORDS.md) retains calibration caveats. The inherited 1.92x/doubling derives from a 2^14-to-2^16 stage comparison spanning two doublings; referee dispute remains open. Source confirms rc3 declares opt-level 3; a matched workload rerun is pending.

Mounted revised-paper Table 3 divides actual virtual trace length by proof-generation time, excluding execution/trace construction; end-to-end includes them. At 2^20 it reports 6.36–7.54M cycles/s and at 2^22, 7.19–8.74M. The canonical commission bar remains 7.2M at 2^22, about 599 KiB proof,11–13ms verify and6GiB RSS. Table 8 applies only to its optimized rows. Compare matching workload/scale, report proof-only and end-to-end separately, and label cross-machine ratios. An inherited 958808 B proof is 936.34 KiB, greater than 599 KiB; the historical report's contrary statement is incorrect.

Proof-size owns the ancestry and exact byte accounting for 25b's approximately 934 KiB/595 KB Mosaic anatomy. Verify-growth owns honest RouteA growth and corruption/output/cross-key probes. No gain counts before independent matched-source/input/host remeasurement.

## Rerun and library choices

```sh
cargo build --release --offline --locked
python3 scripts/audit-parameters.py
bash scripts/selfcheck.sh
cargo test --release --offline --locked
SRC="$PWD" CARGO_TARGET_DIR="$PWD/target" OUT="$PWD/bench-native" CY=4096 bash scripts/referee/batch.sh
```

The build needs a provisioned Rust toolchain and no network: vendor/ plus .cargo/config.toml replace crates.io. Release dependencies include RustCrypto sha2 0.11.1 and rayon 1.12 with vendored transitives. [Library choices](docs/library-choices.md) records licences/provenance and inherited alternatives/benchmarks. Custom variable-field arithmetic, protocol-specific Merkle framing and binary RS machinery remain; fresh architecture/library investigation is active. Representation changes remain possible through coordinated sound migrations; byte identity alone is not grounds to reject a better implementation. x86_64 is newly exercised here; aarch64 PMULL has inherited cross-compile/property evidence but no new silicon measurement.

## Teams and remaining work

All three leads were admitted from the first root turn with codex/openai/gpt-6.1-sol, xhigh and subscriptions. Each carries canonical be-ambitious/research-director/profile-authoring and must staff three independent Runtime workers in separate sandboxes. Target 13 boxes includes root; latest root tree observation has 7 running descendants (3 leads, 3 prover-rate leaves and a release referee), 8 Runtime nodes including root. Direct materialization receipts confirm the prover-rate and proof-size lead sandboxes; the verify-growth lead has recorded its sandbox identity. Other launches are acquiring or unconfirmed at this checkpoint. This is not 13 live boxes. Remaining admission/provisioning is being resolved; root alone monitors and delivered steers after idle-team observations.

Approaches: exact baseline reproduction (build/selfcheck/native 15 accepted); independent references (active); full soundness and budget audit (active); real 2^20 stage profile (active); 25b byte anatomy (active); RouteA real growth (active). Rewrites/codecs are gated by prerequisites. No new performance gain or record promotion is claimed. Required gaps, inherited referee dispute, missing full Lab verdict and paper-scale evidence remain explicit. Immutable candidates are checkpoints, not acceptance.

## New native correctness observations

One fresh seed per guest on source a19cd9f; flags 4096 throughout. These are single contended observations, with CPU time/RSS unmeasured. No speedup claimed. Native receipts and seeds are in Knowledge review/artifacts/baseline-native-results.json.md.

| Guest | Retired RV64I | Padded virtual rows | Prove s | Verify ms | Proof B | Key B |
|---|---:|---:|---:|---:|---:|---:|
| fibonacci | 163 | 256 | 2.12 | 77 | 494376 | 155 |
| hot-cell-increment | 27 | 32 | 0.96 | 54 | 433524 | 155 |
| stream-copy | 49 | 64 | 1.29 | 75 | 465056 | 155 |
| pointer-chase | 235 | 256 | 2.04 | 68 | 494376 | 155 |
| binary-search | 60 | 64 | 1.66 | 75 | 480992 | 155 |
| radix-sort-u64 | 67 | 128 | 2.87 | 77 | 502332 | 155 |
| lz4-decode | 414 | 512 | 4.79 | 73 | 577060 | 155 |
| varint-decode | 638 | 1024 | 6.28 | 87 | 594032 | 155 |
| sha256 | 3807 | 4096 | 17.13 | 83 | 854060 | 155 |
| keccak-f1600 | 7038 | 8192 | 33.13 | 87 | 900128 | 155 |
| sha256-merkle-path | 32651 | 32768 | 61.47 | 54 | 934752 | 155 |
| erc20-transfer | 68 | 128 | 0.95 | 49 | 507340 | 155 |
| erc20-transfer-from | 93 | 128 | 0.89 | 42 | 548124 | 155 |
| erc20-mixed-block | 560 | 1024 | 2.17 | 41 | 602312 | 155 |
| evm-erc20-transfer | 1000 | 1024 | 2.83 | 46 | 918356 | 155 |
