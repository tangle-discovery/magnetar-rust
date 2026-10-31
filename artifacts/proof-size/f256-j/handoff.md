# F256 memory-path handoff

The active register, RAM, scan, final-state, shift-router and store-router paths consume the shared F256 field throughout. A fixed-input native proof verified after the lift and after the final decoder guards. Its bytes increased by 24. This is a conditional premise repair; end-to-end 120-bit security remains unestablished and the manifest remains security_bits=0.

Worker actor: magnetar-rust-sandbox-20261031j:s1:s1. Sandbox: sandbox-644c615112b3. Branch: runs/magnetar-rust-sandbox-20261031j/sandbox-644c615112b3. Final protocol source: 02cbbd6. Baseline: a72a28c (protocol source inherited from 9d14b0f). The configured push ref is refs/disco/magnetar-rust-sandbox-20261031j/sandbox-644c615112b3. Root owns integration and whole-system acceptance.

| Commit | Complete change |
|---|---|
| c520cbb | Coupled register/RAM/scan F256 protocol implementation and contracts |
| 0c2ad8e | Final-XOR state and shift/store router F256 implementation and contracts |
| 49e9505 | Isolated c3.rs activation; route this commit through root |
| ac105ac | Validate Twist counts and point geometry before slicing |
| 02cbbd6 | Preserve RouterStore's degree-eight round in decoder (nine coefficients) |

The ac105ac decoder cap exposed a regression in the valid store test; 02cbbd6 corrects it. Integrate through the final commit, not the intermediate decoder. Final seven path tests and final selfcheck passed.

## Source and interfaces

Active C3 imports alias memwire256 as memwire and memwire_stages256 as memwire_stages. Original F128 modules are retained as legacy reference/test paths and are excluded from these active imports. No shared field, hash, transcript or PCS was forked. memshape256 holds protocol factor/message containers and drives shared mfield::tower256::F256, mpoly F256 routines, msumcheck interpolation and mhash::Transcript.

StageClaim is { code: u32, point: Vec<F256>, value: F256 }. TwistStageProof uses F256 for q, r_j, prior, all BoundSc round coefficients/rho/terminal claims, RAM0 iota, increment decompositions, fresh points/value, refined one-hot r/r_prime/C, and bitbind gamma/bits. Existing public prove/verify argument order and output shapes are preserved. StateStageOut/ShiftStageOut/ShiftChecks/StoreStageOut/StoreChecks now use F256 points and values. The public key, guest witness words, table indices and source bit values keep their existing representations.

Every challenge uses Transcript::challenge_field256; messages use absorb_field256 or canonical concatenated 32-byte absorption. Versioned semantic labels are absorbed before each repaired stage. The source identities are retained: I2/I3 read/write selection, I1 history reconstruction, refined collision and nonempty checks, bit binding, packed/eq-compressed increments, final state XOR, and public routing identities. Fresh packed increment is now explicitly checked against its bit decomposition. Shared field/transcript tests and direct auxiliary/segment evaluations passed. The mounted paper's sections 4.4 and 5.4 supplied the algebra.

## Canonical codecs and exact bytes

Six inner codecs are version 2 (u32 LE prefix). Outer MAGP framing remains version 1. The combined state wrapper remains version 1 with two length-framed children: final-state v2 and existing adjacent-continuity v1. F256 is 32 LE bytes, lo || hi. Every 32-byte field word is valid; nonzero high limbs must decode. Canonical rejection applies to version, framing, flags, claim inventory/order, count/point geometry and trailing data. There is no projection back to F128.

For a BoundSc with R rounds, M total coefficients, C unique terminal claims and R echoed coordinates, bytes B = 12 + 36R + 32M + 36C. Final-state bytes = 12 + 64n + 32w for n cycle variables and w columns. Shift bytes = 1092 + B. Store bytes = 164 + B; store cycle rounds have degree 8 and 9 coefficients. Twist follows the source field/count order; every old field slot was already 32 bytes, so its only length change is the four-byte v2 prefix. No size tuning was performed.

| Register path | before bytes | after bytes | delta | source |
|---|---:|---:|---:|---|
| Register path | 48876 | 48880 | +4 | before-sections.json / after-sections.json |
| RAM path | 74836 | 74840 | +4 | same native ELF/input/geometry |
| Scan path | 22500 | 22504 | +4 | same native ELF/input/geometry |
| State including continuity | 2260 | 2264 | +4 | same native ELF/input/geometry |
| Shift router | 5388 | 5392 | +4 | same native ELF/input/geometry |
| Store router | 4312 | 4316 | +4 | same native ELF/input/geometry |
| Complete native proof | 462812 | 462836 | +24 | header 16 + lengths 40 + ten sections |

VS 8356, tape 24856, Shout 9796 and Mosaic 261576 bytes are unchanged in length. Source/input/binary/proof hashes are in baseline-receipt.json and final-receipt.json. The final proof rerun was byte-identical to after.bin. Both headers record log_t=7, 128 rows and 108 retired instructions, despite the requested --cycles 4096. These are short halted proofs. Paper-scale proof sizes remain UNKNOWN.

Hardware: AMD EPYC-Genoa, 12 visible CPUs, cgroup cpu.max=800000/100000, memory.max=17179869184. MAGNETAR_THREADS=2. Native prove wall/CPU/peak RSS: UNKNOWN. Individual verify reports are retained as diagnostics; no speedup is claimed.

## Executed checks and rerun

Pinned Rust 1.90.0 was installed without privilege escalation after diagnosing the empty toolchain mount. Use /opt/cache/cargo/bin on PATH and unset stale RUSTC_WRAPPER=sccache. Run Cargo from repo/ so its vendored-source config applies.

```bash
export PATH=/opt/cache/cargo/bin:$PATH
unset RUSTC_WRAPPER
cargo build --release --offline --locked
MAGNETAR_THREADS=2 cargo test --release --offline --locked -p mprove --test memwire256_props --test memwire_stages256_props
MAGNETAR_THREADS=2 cargo test --release --offline --locked -p mprove --lib -- --test-threads=2
cargo test --release --offline --locked -p mfield -p mhash -p mpoly -p msumcheck
GUEST_ELF="$PWD/guests/fibonacci.elf" GUEST_ELF2="$PWD/guests/hot-cell-increment.elf" MAGNETAR_THREADS=2 bash scripts/selfcheck.sh
MAGNETAR_THREADS=2 target/release/magnetar-preprocess --program guests/fibonacci.elf --vk artifacts/proof-size/f256-j/vk.bin
MAGNETAR_THREADS=2 target/release/magnetar-prove --program guests/fibonacci.elf --input artifacts/proof-size/f256-j/input.bin --cycles 4096 --proof artifacts/proof-size/f256-j/rerun.bin --public artifacts/proof-size/f256-j/rerun.json
MAGNETAR_THREADS=2 target/release/magnetar-verify --vk artifacts/proof-size/f256-j/vk.bin --cycles 4096 --proof artifacts/proof-size/f256-j/rerun.bin --public artifacts/proof-size/f256-j/rerun.json
```

Offline builds passed. Final path contracts: 7 passed, including register/RAM full protocol-message modification sweeps, all three Twist geometries, high-limb points/gamma/weights, direct auxiliary/segment evaluation, malformed codecs and short-point rejection. Before the final geometry-only guards, mprove library: 73 passed. Shared crates: 31/38/14/29 unit tests plus 3 field integration tests passed, with one ignored benchmark. Final selfcheck: PASS=14 FAIL=0 SKIP=0. Its reported growth probes reuse the same short halted trace; true 2^20 growth remains UNKNOWN.

Native high-half modifications reject in each repaired section: register byte8400, RAM57284, scan156988, state179508, shift181764, store187168. Each mutation XORs one byte with 1. The final native verifier commands, exact modified hashes, return codes and rejection reasons are in native-high-limb-controls.json; modified.bin preserves the store control. Wrong output and cross-key rejection also passed selfcheck. No accepted modified proof was observed in these executed controls.

## Remaining obligations and publication

A larger challenge field alone establishes no whole-system theorem. Every returned claim still needs its common earlier commitment or sound virtual consumer, address/index ties and exact-one premises. Tape/Shout support and complete batching/PCS and ROM/QROM noninteractive losses remain with their owners. The inherited Vk.security_bits=120 check labels that field an achieved level; root must reconcile this target field with honest manifest security_bits=0. No unsupported whole-system 120-bit conclusion follows from this handoff.

The assigned state page was submitted within 15 minutes and updated with measured bytes. Initial code pages were submitted as Knowledge receipts #1–#3; state update #4 and reads #5 onward returned asynchronous pending responses. Final source pages under artifacts/proof-size/f256-j/source/ carry the complete final files. Pending persistence is reported honestly until confirmed. Reader prose: 272 words before links, no meta sentences, jargon, slop or debris; source links added for numeric rows. Render audit UNKNOWN because Chromium is unavailable. Root owns the user-facing first screen and cold-reader checkpoint.
