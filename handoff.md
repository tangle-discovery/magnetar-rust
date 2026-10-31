# Magnetar Rust — 20261031f integration handoff

**The current soundness gate is open.** The inherited native CLIs produce honest proofs and pass ordinary rejection checks, but independent audits found protocol defects. The manifest temporarily declares **0 established end-to-end security bits**, with **target120 and actual S149/rate1/8 unchanged**. This is a disclosure of an unestablished bound, not a new target. [Current security gate](docs/SOUNDNESS-CURRENT.md) names each defect and repair owner; [gaps.json](gaps.json) names every affected registered claim.

The preserved production baseline is **9a945f651e3b2f2e1b1e78901c497ea10b9872e5**, including rc125 and later22a Route A. No protocol optimization has been integrated in this run. [Historical handoff](docs/handoff-before-20261031f.md) retains earlier evidence, not current certification. User decisions should be based on the open gates and measured scopes below.

## What runs, and what must be repaired

The offline Rust workspace has separate native preprocess/prove/verify commands. Preprocessing sees the program, not its input, and emits a155-byte key. Verification reads only key/public instance/proof. The implementation includes binary/field SIMD R1CS and Virtual Spartan, BinaryTwist registers/RAM/tape/state, BinaryRouter shifts/sub-word stores, BinaryShout, and a MosaicPCS witness commitment with ring switching and Ligerito, plus preprocess ROM/RAM0 openings. SHA-256 is the standard hash transcript; the implementation has no trusted setup, curve, lattice or algebraic hash dependency.

The intended RV64I Harvard machine has immutable public instruction memory, separate mutable data memory, deterministic virtual expansion and the commission's aligned base-ISA/ECALL rules. Shifts include word variants; Router stores include byte/halfword/word widths. **Proof of the whole fetch-decode-execute chain is not yet established:** the audit found excluded cross-step rows and no general adjacent-state argument in the replacement state check. Also, the prover extends the budget and C3 verification ignores a positive cycles flag. Zero-input keccak retires7038 instructions and Merkle32653; the required halt-within-N contract remains open.

Independent source audits agree that cm_G is first committed/absorbed after VS challenges. Spartan and compact tape/Shout bridges omit prover-message absorption before challenges. A standalone impossible0*0=1 relation was accepted by the real VS library, independently rerun by root after9ecd492 with UNSAT_VIRTUAL_SPARTAN_ACCEPTED=true and damaged control rejected. Root independently generated a fresh honest proof, changed65 bytes in its first cubic round polynomial, and obtained native CLI acceptance for the same public output. This is an executed binding defect; no false-output C3 CLI forgery is asserted. Ordinary one-byte/output/key probes do not cover it.

Other open seams: active memory/router/state challenges are F128 despite the blanketF256 ledger; tape/Shout F256 sums retain F128 weighting tests; virtual witness segments are committed instead of source-faithful discharge; Shout exact-one refinement and formal QROM loss need proof; the complete noninteractive loss accounting remains unsettled. The former PCS n35/n36 query-index abort is repaired below. None is excused by a green honest test. Three teams are repairing commitment order, message absorption and actualF256 wiring in parallel before any tuning promotion.

## Checked repairs and independent reference evidence

Root9ecd492 repairs PCS query sampling at2^32/2^33 rows using a separately domain-separated, unbiased64-bit draw. Previously functioning small domains retain the exact32-bit challenge stream. All advertised shapes n6..36 reject a structurally shaped malformed proof without abort; full-width distinct/sorted queries, prover/verifier replay, small-stream compatibility and PCS honest round-trips pass. This operational repair does not certify the other reductions or demonstrate an honest2^35-sized proving run.

The shared-F256 state-continuity argument1de9f93 checks a shifted-row identity with a closed successor kernel and returns two component-opening obligations. Its independent Boolean-cube/chain/high-limb codec checks pass. It is not yet called by C3, so adjacent-cycle execution binding remains open.

[Official QEMU evidence](work/reference-rv64i/report.md) uses15 unchanged delivered ELFs,7 shared seeds and an explicit GDB ECALL adapter. Root independently reran105 guest comparisons and385 generated-instruction comparisons with3 new random seeds plus4 boundary seeds; all pass, and6 deliberately damaged reports reject. [Root receipt](docs/sources/reference-rv64i-root/receipt.json.md) binds exact ELFs, seeds and result hashes; source/commands are in scripts/reference-rv64i-root.py. QEMU10.0.13 executes ordinary instructions; the adapter only handles the commission ABI. The repository Python referee has genuine LUI/AUIPC/word sign-extension and missing-instruction defects: frozen incumbent91/105, corrected owned artifact105/105 beside QEMU/models. The shared referee stays frozen. Private-check interpreter agreement and outside claims-auditor acceptance remain UNKNOWN. Finite output comparisons do not prove universal Harvard/fault semantics, proof soundness, or performance.

## Security accounting

Unique-decoding query arithmetic is correct under its stated regime:149 queries at rate1/8 give **123.681174785095 bits per partial level**, or **120.359246690208 bits** after a ten-level union. These figures are conditional on sound reductions and transcript bindings. The conservative existing memory/router/state charges alone sum4866/2^128 and yield a115.751-bit bound before other terms; this is not actual attack complexity or a full certificate.

The intended challenge field is shared GF(2^256), with GF(2^128) packed values. Every reduction's actual rounds, degrees, weighting tests and field must be repriced after repair. The historical [soundness ledger](docs/SOUNDNESS.md) is explicitly superseded by the [current gate](docs/SOUNDNESS-CURRENT.md). Declared ROM/QROM versus CR-only framing and the missing exact noninteractive loss theorem remain visible. A legacy VK120 parser field is not treated as soundness evidence.

One Mosaic witness commitment and one evaluation argument are intended; ROM/RAM0 have preprocess commitments/openings. The source requirement that virtual segments remain uncommitted is currently unmet. No current whole-system120-bit, succinctness-growth or independent cryptographer acceptance is claimed.

## Exact-release2^20 diagnostic profile

[Full stage table, paper cost model and all provenance](work/prover-rate/stage-profile.md) bind unchanged production source9a945f6, compiler settings, binaries, ELF, seed, proof, commands and raw samples. This is an unsafe-baseline diagnostic, not a faithful120-bit performance result.

| Quantity | Observed |
|---|---:|
| Padded virtual traceT | 1,048,576 |
| Retired RV64I instructions | 732,652 |
| Trace fill | 69.87% |
| Prover CLI wall / CPU | 625.462636s / 2705.859327s |
| Lifetime peak RSS(wait4) | 6,215,484KiB(5.93GiB) |
| Proof / key | 912,812B /155B |
| Separate verifier process wall /CPU | 49.480601ms /48.620ms |
| Padded cycles/s /retired instructions/s | 1676.480639 /1171.376126 |

Measured sandbox67b62d65e583: Intel i9-9900K@3.60GHz,8CPU quota,16GiB, rustc1.90.0, opt-level3/thinLTO/codegen-units4/panic abort. Thread controls unset; maximum extant threads25, average CPU/wall4.326. Root's i7-8700 checks are a different host, not a speedup comparator. Stage CPU/RSS are sampled process deltas/current RSS at nominal20ms, max gap62.858ms; exact continuous stage-only peaks remain unknown.

| Dominant stage | Wall seconds | CPU seconds(sampled) | Peak sampled RSSKiB |
|---|---:|---:|---:|
| Virtual Spartan | 203.222 | 1032.19 | 750684 |
| Output tape | 148.912 | 659.43 | 3397456 |
| BinaryShout | 47.538 | 268.48 | 2671056 |
| Mosaic batching | 38.591 | 131.94 | 3108200 |
| BinaryTwist RAM | 37.879 | 104.92 | 1244096 |
| PCS commitment | 32.889 | 229.30 | 6216264 |

VS+tape consume56.3% of CLI wall. VS repeats original-witness scans across19 later instance rounds; source-model counts4.53billion union-row pair visits. The broad distinct-address RAM path also contains an R×W matrix barrier absent from the paper's linear-T promise. These are representation/construction redesign candidates after correctness clearance. No micro-kernel gain is claimed.

Historical rc3 Cargo source is opt-level3. The1.216→4.482s series belongs to the older2026-10-20 verify-scale sweep, not a bound22a rc3 run: raw quadrupling3.685855, true-doubling factor1.919858. Native binary hash/precise host receipt are missing there. The roughly1000x diagnosis is not independently bound to exactrc3 source/input/hardware. [Audit](work/prover-rate/algebra-audit.md) preserves those limits and corrects the old2341s/~0.5M cycles/s units error. Referee dispute **c309bb08b9af remains open**.

## Reproduce and present checks

```sh
cargo build --release --offline --locked
GUEST_ELF="$PWD/guests/fibonacci.elf" bash scripts/selfcheck.sh
python3 scripts/reference-fips.py --out fips-observations.json
```

Root build/selfcheck after query repair:14 passed,0 failed,0 skipped, including honest acceptance, key cap,16 one-byte flips, wrong-output and cross-key rejection. Its short guest at different cycle flags does not establish true-trace growth. Root hash harness passes34 guest-output comparisons against a NIST SHA-256 vector, an XKCP zero-state Keccak vector and hashlib/OpenSSL SHA-256/Merkle outputs; [evidence](work/reference-fips/report.md) is distinct from independent ISA/proof verification.

Root sandbox7360dff594c6: Intel i7-8700,8CPU quota,16GiB,Linux6.8.0-101-generic,Rust1.90.0. A stale absent sccache wrapper had to be cleared. Dependencies are vendored; [library choices](docs/library-choices.md) record RustCrypto sha2/Rayon, licences and historical alternatives. No new library win is claimed. x86_64 runs here; fresh aarch64 execution remains unmeasured.

Three gap teams remain active: [prover rate](work/prover-rate/state.md), [proof size](work/proof-size/state.md), [verify growth](work/verify-growth/state.md). Every lead initially admitted3 independent sandbox workers with Codex gpt-6.1-sol/xhigh/subscription and canonical skills. Audits that settled are being continued from their sessions/branches for assigned repairs; releases record actual live/queued counts and materialized boxes. Root alone monitors. Separate external-reference assignments cover Spike/QEMU, real EVM and another proving zkVM; QEMU evidence is now rerun and provisionally assessed above, while real-EVM/second-zkVM and final required-claim acceptance remain open. GTR is read-only.

The [dependency plan](review/plan.md) has been reordered by executed falsifiers. Root integrates only checked repairs and independently reruns adversarial probes, then re-derives full security, correctness and true-trace growth before dominant-stage redesign. The target remains the paper's7.2–8.7M cycles/s,~599KiB and11–13ms at2^22 on12M4Max performance cores. Hardware/outside-expert anchors remain provisional. Full Lab SOLVED verdict is **unknown**.

