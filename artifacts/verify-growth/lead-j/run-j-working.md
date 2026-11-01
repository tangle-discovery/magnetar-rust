---
kind: evidence
---
# Verify growth — run j

**The repaired source meets the fixed [≤8× verifier-growth bar](routea-repaired-j.md): [0.769728× process wall time and 1.161741× warm compute time](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md).** Both honest proofs are complete. The lead recomputed the raw measurements, matched source/native digests and replayed acceptance and rejection controls. Keep root's full-system soundness and parameter repairs ahead of tuning.

**Measured [256× padded-trace growth: PASS](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) on frozen native source `464ca04`.** Actual retired instructions grow [233.254×](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md); this is not an [exact 256× retirement experiment](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md). The earlier interrupted large run remains recorded and is superseded by the worker's completed recovery. [Completed pair](routea-repaired-j.md), [independent review](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md).

| Repaired matched measurement | Small | Large |
|---|---:|---:|
| Requested retirement ceiling | [4096](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [1048576](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Retired RV64I instructions | [3141](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [732652](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Virtual rows before padding | [3142](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [732653](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Padded proof rows | [4096](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [1048576](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Proof bytes | [544960](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [914816](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Prove wall seconds | [5.036131](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [387.553247](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Prove CPU seconds | [11.111963](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [1534.489862](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Prove peak RSS bytes | [315383808](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [7010385920](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Process-cold median verify ms | [53.236184](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [40.977389](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Median verify CPU ms | [52.508](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [40.307](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Verify median peak RSS bytes | [31981568](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [31981568](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |
| Warm compute median ms | [12.18](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) | [14.15](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) |

The [source-bound receipt](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md) records native/input/proof digests and resources; the [native control argv](../../artifacts/verify-growth/lead-j/repaired-independent-controls-summary.json.md) are expanded and source-bound. Each rung accepted the honest proof and rejected changed proof, wrong output, cross-program key, changed requested budget and coordinated serialized-budget/flag mutations. The lead reran [15 paired native commands and four capsule controls](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md). These executed controls support the measured protocol behavior; full soundness remains open.

All compared verification samples ran on worker host `922dc1b72d6d`, sandbox `sandbox-969005afa8b0`: AMD EPYC-Genoa x86_64, quota `800000 100000`, affinity/cpuset `0–11`, [16 GiB, six requested threads, Rust/Cargo 1.99.1](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md), release opt-level three/thin LTO/four codegen units. Native source is frozen at root `464ca042f9626e9634f90935f566061d1c5c75d6`; the complete source/binary closure was matched locally. Worker evidence is `a70f6bd`, portable capsule `332dcc2`, delivery checkpoint `a859fcc`. No shared protocol primitive changed. Future primitive/parameter changes require a fresh measurement.

One warm-up precedes seven interleaved process samples per rung. Warm measurements use three batches of eight repeats, excluding each first repeat. Process timing includes startup and file/key/public parsing; warm timing still includes proof decoding inside `verify_c3_for_cycles`. The lower large-rung process median is observed variation, not a speedup claim. The small prove measurement comes from the worker's local regeneration of the identical proof bytes; the larger prove overlapped light diagnostics and packaging. No paper-rate or cross-host speed comparison is inferred. Virtual counts include the first halted row.

Exact seed: `c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222`. For [K=12/20 and N=4096/1048576](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md), the commands were:

```sh
target/release/magnetar-preprocess --program guests/scale/bin/fibonacci-scale.eK.elf --vk VK
target/release/magnetar-prove --program ELF --input SEED --cycles N --proof PROOF --public PUBLIC
target/release/magnetar-verify --vk VK --cycles N --proof PROOF --public PUBLIC
```

The receipt expands every placeholder to an absolute path and records the environment. The verifier's working directory contains statement/proof files; no OS read-denial jail was measured. Warm and process ratios are bounded by the fixed eightfold bar for this measured source. [Route A source binding](routea-j.md) preserves the tensor-basis attribution: the rc4 terminal function is byte-identical, but surviving historical rung artifacts postdate rc4 and exact historical binary/host binding is unknown. The older unsafe-baseline pair on `837d34a` measured [0.859242× wall and 1.150718× warm](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md). Historical rc2 growth [11.51×](routea-j.md) remains above the fixed 8× bar on its different source.

Requested N is an exact retirement ceiling, not a padding request. The CLI uses `verify_c3_for_cycles`, which consumes the external requested N. The `verify_c3` API consumes the encoded budget; its contract covers that encoded statement. External-budget assurance requires the entrypoint that receives and checks the caller request. A halted execution may retire fewer instructions; the prover must reject one requiring more than N. Virtual expansion and padded geometry are separate quantities. The original tiny/loop receipts omit unpadded virtual counts. The completed shift fixture records them explicitly; its successful virtual count includes the first halted row.

| Strict-budget case | Exact N | Observed retired | Virtual rows before padding | Padded rows | Prove / same-N verify | Changed verifier N |
|---|---:|---:|---:|---:|---|---|
| Tiny guest needs three instructions | [1](budget-review-j.md) | Not recorded | Not recorded | No proof | Reject / unavailable | Unavailable |
| Tiny guest exact bound | [3](budget-review-j.md) | [3](budget-review-j.md) | Not recorded | [8](budget-review-j.md) | Accept / accept | [2, 4, 12 reject](budget-review-j.md) |
| Tiny guest below ceiling | [12](budget-review-j.md) | [3](budget-review-j.md) | Not recorded | [8](budget-review-j.md) | Accept / accept | [11, 13 reject](budget-review-j.md) |
| Loop needs [2049 instructions](budget-review-j.md) | [2048](budget-review-j.md) | Not recorded | Not recorded | No proof | Reject / unavailable | Unavailable |
| Loop exact bound | [2049](budget-review-j.md) | [2049](budget-review-j.md) | Not recorded | [4096](budget-review-j.md) | Accept / accept | [2048, 2050 reject](budget-review-j.md) |
| Tiny guest, larger ceiling | [2049](budget-review-j.md) | [3](budget-review-j.md) | Not recorded | [8](budget-review-j.md) | Accept / accept | [2048, 2050 reject](budget-review-j.md) |
| Register-shift guest over budget | [8](budget-j-expansion.md) | [8, unhalted](budget-j-expansion.md) | [14](budget-j-expansion.md) | No proof | Reject / unavailable | Unavailable |
| Register-shift guest exact bound | [9](budget-j-expansion.md) | [9](budget-j-expansion.md) | [16](budget-j-expansion.md) | [16](budget-j-expansion.md) | Accept / accept | [8, 10 reject](budget-j-expansion.md) |
| Register-shift guest below ceiling | [10](budget-j-expansion.md) | [9](budget-j-expansion.md) | [16](budget-j-expansion.md) | [16](budget-j-expansion.md) | Accept / accept | [8, 9 reject](budget-j-expansion.md) |

Changing both the serialized request [12→13 and the verifier flag to 13](budget-j.md) rejects with `RoundSumMismatch`, demonstrating transcript binding beyond an integer comparison. [Budget repair](budget-j.md), [independent receipt review](budget-review-j.md). The lead recomputed [21 assertions and matched 12 source file digests](budget-review-j.md). The lead independently replayed the shift fixture's [twelve native commands](../../artifacts/verify-growth/lead-j/expansion-review.json.md): the successful execution has [15 active rows plus one halted row](budget-j-expansion.md); the overrun already produced output but still rejects. Its [N=9 and N=10 proofs have distinct digests](../../artifacts/verify-growth/lead-j/expansion-review.json.md) and reject each other's requested N. [Independent expanded-instruction review](budget-expansion-review-j.md). Worker extension commits `d2de1d8` and `b05f89b`, lead replay `fd6c07d`, add no native protocol mutation. Root integrated the series through `bfe2588`, independently ran its native budget table and controls, and measured the added budget frame at eight bytes. Isolated `c3.rs` commits: `236f811`, `9d04c29`.

| Required check on repaired source | Executed result |
|---|---|
| `cargo build --release --offline --locked` | Pass |
| `scripts/selfcheck.sh` | [14 passed, 0 failed, 0 skipped; tightened ≤2× predicate](../../artifacts/verify-growth/lead-j/repaired-checks-summary.json.md) |
| Native `check-current-binding` | Honest accepts; changed polynomial changes challenge and rejects; invalid relation rejects |
| Extra native statement controls | Wrong output and cross-program key reject |

These [repaired-source receipts](../../artifacts/verify-growth/lead-j/repaired-checks-summary.json.md) precede the interrupted large proof; they remain valid independently. [Pair driver](../../artifacts/verify-growth/lead-j/routea-evidence-repaired.py.md), [paired controls and warm driver](../../artifacts/verify-growth/lead-j/routea-followup-repaired.py.md). The calibrated report assessor remains arithmetic tooling, not a security certificate. The true-trace intermediate rung gives [1.252833× proof bytes for fourfold padded rows](routea-repaired-j.md), within the fixed twofold proof-size bar. The short halted selfcheck timing alone cannot settle true-trace growth.

The completed [transcript/ISA audit](transcript-isa-j.md) reports [six independent QEMU register/PC comparisons, 21 rejected native statement/state mutations with an honest control, and 28 halt-boundary cases](transcript-isa-j.md). Across three seeds, [Keccak retires 7038 instructions and Merkle 32651–32653; none halts at 4096](transcript-isa-j.md). Merkle's five SHA calls process seven compression blocks. Current guest overruns do not prove universal impossibility; no commission dispute is established. A fresh faithful guest reduces zero-seed Keccak to [4705 retired instructions from 7038](guest-fit-j.md), while retaining all standard rounds and base RV64I. The lead independently replayed [37 reference cases and 40 native commands](../../artifacts/verify-growth/lead-j/guest-independent-review.json.md): eight honest proofs verify, overrun attempts emit no proof and changed budgets reject. The [four native seeds still overrun 4096; the finite reference sample spans 4701–4722 instructions](../../artifacts/verify-growth/lead-j/guest-independent-review.json.md). [Checked partial reduction](guest-fit-j.md), guest implementation `275c9bc`. Merkle is unchanged. **A faithful 4096-cycle fit and a universal commission conflict both remain unproved.** Root owns the Geth/Jolt references and full claim ledger.

| Active Runtime role | Actual worker | Sandbox |
|---|---|---|
| Budget public-interface completeness | `s2:s5` | `sandbox-b1ce8333a218` |
| Repaired matched pair and tensor audit | `s2:s3` | `sandbox-969005afa8b0` |
| Faithful Keccak/Merkle cost repair | `s2:s4` | `sandbox-20503f9e212d` |

All actor IDs have prefix `magnetar-rust-sandbox-20261031j:`. Followups were admitted with serialized spawn calls. After the original budget worker settled, three concurrent live workers were restored by [spawn receipt 15](../../artifacts/verify-growth/lead-j/followup-registration.json.md). All use the mounted Codex/OpenAI/gpt-6.1-sol/xhigh/subscription profile, all inputs and canonical skills at every depth. [Followup registration](../../artifacts/verify-growth/lead-j/followup-registration.json.md). All original workers settled, including `s2:s1`/`sandbox-dcb3168e5087`; each complete output was read before its followup. The budget worker confirmed all its report/code/artifact pages written. The [guest construction](guest-fit-j.md) and [interface audit](budget-interfaces-j.md) recorded early state in their actual boxes. All original children recorded state [within 15 minutes](../../artifacts/verify-growth/lead-j/registration.json.md). Root alone monitors the fleet and owns canonical shared source pages.

Lead evidence commits were rebased onto `464ca04`; `82cdbf6`, `6c7bf06`, `fbd4764`, `0027482`, `1b6aa66`, `ae71e73`, `fa11285`, `fd6c07d`, `4824b16` preserve arithmetic calibration, baseline checks, budget review and repaired diagnostics. Tool failures and unknown process exit are retained rather than converted to passes. Knowledge locks previously timed out; the [original 184-file packet](routea-j.md) is pushed, with page delivery still unconfirmed. Packet SHA-256: `4d30f4be9cc0a81e2b49f462db84b1189bcbd21dbaff118e6ca2101e749f4514`.

Field/regime, virtual-discharge, exact-one and noninteractive theorem premises remain gated by root's ledger. No full 120-bit security, operator acceptance or cold-reader pass is claimed.

Reader check: prose measured on this working copy; render remains unknown because Chromium is absent. Root owns the final first-screen cold-reader checkpoint.

The completed repaired capsule is [2759596 bytes](../../artifacts/verify-growth/routea-repaired-j/final-evidence-index.json.md), SHA-256 `55ffe9f8f685ca40bdefd1c9d4d564df98cfde4a2aa237109af1adbc3f9b325c`. Its index links the published chunks; source-bound raw receipts, proofs, keys, ELFs and verifier bytes are portable. The lead independently validated every capsule file and reran honest/modified controls. [Parent recheck code](../../artifacts/verify-growth/lead-j/check-completed-pair.py.md), [guest replay code](../../artifacts/verify-growth/lead-j/check-guest-replay.py.md).
