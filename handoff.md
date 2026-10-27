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

**Cycle-budget correction candidate:** working commit `085343bc94d1f16d408f513e0a9e73d06d89ddf5` enforces halt within N retired RV64I instructions and checks the TwistState-authenticated retired counter against the verifier flag. Virtual expansion and halt padding have an independent internal allowance; existing micro APIs are preserved. All23 native boundary/adversarial scenarios, selfcheck14/14 and release tests512/0/2 pass. The same honest proof bytes are retained. On the exact same8-instruction fixture, baseline5a0224f proves and verifies atN=1, while the correction rejectsN=1 and acceptsN=8. Independent referee rerun is pending; this is a working step, not a promoted release. Native keccak-f1600 retires7038 and sha256-merkle-path32651, so these delivered guests remain incompatible with4096 as a strict budget. No floor reinterpretation or check change is made. Dispute c309bb08b9af remains separate and open.

**Required RAM completeness gaps:** verify-growth independently reproduced a valid nonzero initial word at address0 rejected by the C3 prover. Its inactive memory port reserves cell0. Source also maps word addresses modulo2^27, rejecting real-address collisions2^30 bytes apart; the ABI permits all byte addresses below2^32. These restrictions are now declared against RV64I Harvard semantics and BinaryTwist RAM. A prover-only collision check is not a verifier soundness reduction; a full-address/inactive-port correction is being derived.

**Required commitment-order gap:** source creates the C3 transcript and runs Virtual Spartan plus memory/router/Shout reductions before `prove_pcs` commitsG and absorbs cm_G. The mounted paper Construction3 step1 and Spartan reduction require the witness commitment before challenges. This directly violates the specified order; no concrete forgery or numeric soundness error has been established here. The composed120-bit claim is open until the protocol order and its reduction are corrected and independently checked.

## Soundness and binding

Shipped parameters are S = 149, RS rate 1/8. Virtual Spartan and the compact tape/Shout paths use GF(2^256), an Artin–Schreier extension of GF(2^128). Actual live register/RAM/scan/state/shift/store reductions still use GF(2^128), contrary to the inherited ledger. Their F256 migration is a required repair; witness/codeword data retain the binary-field representation. The chronological [soundness ledger](docs/SOUNDNESS.md) contains superseded drafts as well as latest computations.

Under the proven unique-decoding query bound, error per query is 9/16. `scripts/audit-parameters.py` reads actual manifest/engine constants and compares the exact rational `L*(9/16)^149` with 2^-120. Per-level security is 123.681174785 bits; the ten-partial-level envelope gives 120.359246690 bits. Three levels give 122.096212284 bits: inherited passages reporting 120.70 for that same computation are arithmetic errors. Parameters/regime are unchanged. Three degraded-manifest canaries (mismatch, NaN declaration, overdeclaration) were rejected.

The inherited degree/round ledger charges Virtual Spartan, BinaryTwist identities/one-hotness/address virtualization, BinaryRouter shifts/stores, BinaryShout, batching and ring switching at the GF(2^256) scale. The memory/router/Shout subtotal was 7218 units of 2^-256; the EQM tape redesign raised it to 8877 (about 2^-243). At the extended PCS corner, batching/ring-switching/evaluation list 87/72/661 units of 2^-256. Exact initial/final-state and public-output folds rely on their commitment openings. Actual-source audit b0a75a8 found that 4866 of the listed units run over GF(2^128) at logT20. Repricing those units gives a conservative 115.751479395-bit certificate before PCS/Fiat–Shamir. This is neither a demonstrated attack nor a tight upper bound; overall security is UNKNOWN. Dependent tuning is paused for the field and transcript repairs.

The inherited claimed total uses a ROM/QROM Merkle framing and a different Fiat–Shamir loss treatment for field versus query terms; its weaker CR-only alternative is already disclosed. **The new script certifies the query union only. Full reduction, hash-binding model and Fiat–Shamir/QROM loss remain under independent review.** No typed120 declaration or honest/rejection battery supplies that proof. No conjectured proximity gap is permitted.

The 155-byte key commits to program/machine configuration/ROM/RAM0. The transcript includes key and public input/output framing; verifier reconstructs relation shapes without the ELF. Source audit found missing Virtual Spartan round/terminal message absorption and witness commitment after verifier challenges. Message-bound Fiat–Shamir and the claimed construction are unresolved until repaired and independently checked. Host Fiat–Shamir/Merkle hashing uses SHA-256; Keccak is a guest workload. Active C3 intends no algebraic hash, curve, lattice or trusted setup. All source-to-claim mappings remain subject to the independent claims auditor.

## Paper-scale measurements

The profile-paper worker completed the exacta19cd9f release baseline on an allocated IntelCorei7-8700 sandbox:2^20 padded virtual rows,732652 retired RV64I, wall1140.369806s, processCPU5346.285747s,4.688CPU/wall with8 configured workers, wait4peak9197044KiB,958808B proof,52.61ms external honest verify. Source build uses Rust1.90.0, opt-level3/thinLTO/four codegen units/panicabort; its binary/input/ELF/proof hashes and command are in [native profile](work/prover-rate/profile-paper.md). Root continuation checks instead use Rust1.91.1 on an AMD EPYC-Genoa KVM,8CPUquota/16GiB; those hosts/timings are distinct.

Baseline stage walls: buildVS21.25s, VS167.55s, TwistRegs22.24s, TwistRAM28.79s, tape104.84s, scan9.28s, state1.23s, shift7.42s, store16.21s, Shout38.05s, PCS723.09s, ROM0.123s, RAM0.009s. PCS63%, VS15%, tape9% identify the dominant redesigns. Nested PCS: buildG31.30s, commit320.24s, batch246.00s, ring switch16.16s, remaining opening109.40s; do not add these to their parent total. Stage CPU uses external10ms /proc boundary estimates with observer latency, and local sampled RSS peaks are lower bounds, not exact call-site counters. Precise instrumented release/work counters and its overhead control remain in progress; the full required profile is not yet settled.2^22/2^24 remain UNKNOWN. All25 native baseline probes passed; this does not settle soundness.

The observed whole-call rate is about919.5 padded cycles/s. Its raw cross-hardware ratio to the paper Fibonacci2^20 row7.54M is about8200x; paper proof-only timing excludes execution/trace, so this is not a scope-matched speedup or a normalized-machine comparison. The inherited about1000x diagnosis is not adopted as a new measured result. Dominant-stage redesign follows required regime/correctness fixes; micro-kernels remain deferred.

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

All three leads were admitted from the first root turn with codex/openai/gpt-6.1-sol, xhigh and subscriptions; canonical skills are carried through profiles. On attempt2 re-entry Runtime listed14 live descendants plus root:3leads,3rate leaves,4size leaves,3growth leaves and a referee. All3teams are active together. Direct environment receipts establish lead sandboxes06cae77c870f and11c67c771e26; proof-size state names5a209db6c6b7, and profile leaf names configured71b0c746cdc2 with a changed re-entry identity. The full executing-box count remains UNKNOWN until each environment receipt is recovered;15nodes is not asserted as15boxes. Runtime rejects root direct-grandchild observation although tree lists them, so root records this tool limitation and reads native state receipts. No duplicate/replacement workers spawned.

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


## Continuation evidence and status

Working budget correction085343b is pushed only to the root sandbox disco ref. Existing immutable rc1 remains preserved; no new promotion or record gain is claimed while required gaps are open. Rerun `python3 scripts/check-cycle-budget.py` after the exact offline build; expected `CYCLE_BUDGET_OK 23 native scenarios`. Full native receipts, binary hashes and current-host identity are under work/root-cycle-budget/. The development suite is512passed/0failed/2ignored; the Lab remains UNKNOWN. [Continuation log](review/continuation-attempt2.md) records fired kill criteria, reordered work, fleet/tool caveats and next independent check. The original review/log page cannot currently be read although writes report it exists; it is preserved untouched.

## Root continuation, attempt 3

Recovered strict-budget085343b and5b51a00 into root main as3a83fe8/7b3c632; unchanged executable tree is being rebuilt in the current sandbox. Previous passing immutable rc1 is retained, but is not a full-check pass. No new candidate or record promotion while required gaps remain. Root now assigns actual corrective implementation: prover-rate owns pre-challenge witness commitment and Spartan message absorption; proof-size owns live memory/router F256 migration; verify-growth owns full32bitRAM and inactive-port/cell0 semantics plus independent references. The teams coordinate shared C3/PCS seams. Non-mutating profile, anatomy and real verifier-growth measurements continue.

Runtime tree at22:15UTC has12in-flight descendants and2done, across3activegapteams plus referee. Registration is not proof of12liveboxes. Direct lead and published leaf environment receipts exist, while3driver-labelled assignments still need isolation/liveness receipts. Root alone monitors. Costs UNKNOWN. The complete historical dependency plan stays inforce; required-regime kill fired, so tuning follows repairs.


## Completed profile and checked correction, 2026-10-27

The [completed profile](work/prover-rate/profile-paper.md) publishes stage elapsed time, process CPU, sampled local RSS with sampling gaps, cumulative high water, work units, thread counts and achieved parallelism. It binds the source, release build, binary, ELF, seed and actual trace to each run, with the paper's corresponding operation model and timing exclusions.

Three honest proofs completed with identical 958,808-byte proofs. The exact a19cd9f baseline took 1,140.369806 wall seconds and 5,346.285747 CPU seconds, peaking at 8.77098 GiB. The instrumented release took 935.998830/5,214.376702 seconds; the original release with output disabled took 1,119.108718/5,770.505859 seconds. Scheduling and achieved parallelism varied, so these single observations do not establish causal overhead or a speedup. The baseline retires 732,652 RV64I instructions and pads to 1,048,576 virtual rows: 919.505 padded rows/s or 642.469 retired instructions/s.

PCS takes 723.091 seconds (63.4%), Virtual Spartan 167.555 (14.7%) and tape 104.844 (9.2%). These determine the redesign order after the required security repairs. The paper excludes execution and trace construction; its Fibonacci row at 2^20 is 7.54M cycles/s. The baseline interval after trace construction is about 8,045 times slower, with different hardware and remaining scope differences. No hardware normalization is claimed. Historical rc3 opt-level3 is validated in source, while its original binary build receipt remains unknown. Historical 3.685855 growth across two doublings implies 1.919858 per doubling arithmetically; one new scale cannot revalidate that trend or settle c309bb08b9af.

Root integrated 6e3ea41 as 6c5daabe27353457379e5f03f3e2cee51cad00fb, on strict-budget 799cc9c. The complete fixed witness commits before reduction challenges. Prover and verifier use the same versioned prefix binding the canonical key, input, output, trace/retired header and cm_G; the immutable prepared table is opened later. Root independently passed the offline release build, 57 test groups with 513 passed/0 failed/2 ignored, 23 native budget scenarios, 11 fresh binding commands and selfcheck 14/14. [Exact root receipts and recovery state](review/recovery4.md) retain source hashes and native artifacts. Tests ran on the dirty candidate whose executable bytes equal that commit. This is a checked corrective integration, not a full Fiat-Shamir repair or 120-bit certificate. Corrected true-2^20 memory and speed are UNKNOWN.

The latest tree has no working leaves under the original three leads: four leaves completed and six failed. Some failures report driver completion; others report provision/transport recovery. The leads remain registered live. s1 and s2 now return runtime-has-no-inbox, while successor admission refuses successor-live. Both errors were reproduced through report_blocked; direct inspection of exact owned boxes returned sandbox-scoped 403. No duplicate live successor was created. Corrective reviewer s4 has confirmed sandbox-33064494028f, gpt-6.1-sol and a delivered steer. Authored profiles specify xhigh and subscription credentials, with all three canonical skills. Actual live boxes and three active gap teams are not established by the registration count. Root alone monitors; the next turn must drain/reconcile these inert managers, then recover their corrective roles from retained state.

The Lab reported NOT SOLVED for rc1 because required rv64i-harvard retains cycle-budget-contract. Full round/terminal absorption, live F256 migration, RAM domain/cell0, required independent references and external claim settlements remain open. No new immutable candidate or record promotion is submitted through these gaps.
