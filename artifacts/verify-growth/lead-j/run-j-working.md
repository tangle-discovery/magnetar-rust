---
kind: evidence
---
# Verify growth — run j

**The original pair meets the fixed [≤8× verifier-growth bar](routea-j.md): [0.859242× process-cold wall time and 1.150718× warm compute time](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md).** This is a completed measurement on the earlier source, which still had the cycle-budget defect. Its proof geometry grows [256×; actual retired instructions grow 233.254×](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md). Full-system soundness remains open and gates tuning.

**Repaired-source growth: UNKNOWN pending completed matched proofs.** Root integrated and independently checked the strict-budget repair on main `464ca04`. The lead's regenerated small proof completed, but the larger process disappeared across re-entry without a proof or exit receipt. The recheck worker now owns a fresh matched pair. [Interruption and repaired controls](../../artifacts/verify-growth/lead-j/repaired-checks-summary.json.md).

| Original paired measurement | Small | Large |
|---|---:|---:|
| Requested cycle ceiling | [4096](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [1048576](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| [Retired RV64I instructions](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [3141](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [732652](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Unpadded virtual rows | Not recorded separately | Not recorded separately |
| Padded proof rows | [4096](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [1048576](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Proof bytes | [544952](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [914808](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Prove wall seconds | [5.909484](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [595.367274](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Prove CPU seconds | [8.299172](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [1545.951311](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Prove peak RSS bytes | [316030976](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [7010004992](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Process-cold median verify ms | [45.119482](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [38.768569](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Median verify CPU ms | [44.181](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [38.285](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Verify peak RSS bytes | [31461376](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [31461376](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |
| Warm compute median ms | [12.54](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) | [14.43](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) |

The [source-bound timing receipt](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md) retains expanded argv and file digests. Both rungs accepted honest proofs and rejected modified proofs, wrong output and cross-program keys. There was one warm-up followed by seven interleaved process-cold pairs; warm measurements used three batches of eight repeats, excluding each first repeat. These controls measure the implemented protocol, not its full soundness theorem.

Native source: `837d34acf061ba8557e2b74d2219f6f4760fd012`, protocol unchanged from exact `9d14b0f`. Evidence commit: `0114957fa287faa0bc79606021f38776e366a307`; delivery checkpoint: `579fc9d`. Artifact prefix: `artifacts/verify-growth/routea-j/`, including `pair/pair.json`, `assessment.json`, `trace/trace.json` and both rung control receipts. Host `b372ed611f26`, sandbox `sandbox-134ceb73ebda`: AMD EPYC-Genoa x86_64, quota `800000 100000`, cpuset `0–11`, [16 GiB, six requested threads, Rust 1.99.1, opt-level 3/thin LTO/four codegen units](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md). No speedup across hosts or compilers is inferred.

Exact seed: `c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222`. For [K=12/20 and N=4096/1048576](../../artifacts/verify-growth/lead-j/original-pair-summary.json.md), the commands were:

```sh
target/release/magnetar-preprocess --program guests/scale/bin/fibonacci-scale.eK.elf --vk VK
target/release/magnetar-prove --program ELF --input SEED --cycles N --proof PROOF --public PUBLIC
target/release/magnetar-verify --vk VK --cycles N --proof PROOF --public PUBLIC
```

The receipt expands every placeholder to an absolute path and records the environment. The verifier's working directory contains statement/proof files; no OS read-denial jail was measured. [Route A source binding](routea-j.md) preserves the tensor-basis attribution: the rc4 terminal function is byte-identical, but surviving historical rung artifacts postdate rc4 and exact historical binary/host binding is unknown. Historical rc2 growth [11.51×](routea-j.md) remains above the fixed 8× bar on its different source.

Requested N is an exact retirement ceiling, not a padding request. A halted execution may retire fewer instructions; the prover must reject one requiring more than N. Virtual expansion and padded geometry are separate quantities. The original tiny/loop receipts omit unpadded virtual counts. The completed shift fixture records them explicitly; its successful virtual count includes the first halted row.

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

These [repaired-source receipts](../../artifacts/verify-growth/lead-j/repaired-checks-summary.json.md) precede the interrupted large proof; they remain valid independently. [Pair driver](../../artifacts/verify-growth/lead-j/routea-evidence-repaired.py.md), [paired controls and warm driver](../../artifacts/verify-growth/lead-j/routea-followup-repaired.py.md). The calibrated report assessor remains arithmetic tooling, not a security certificate.

The completed [transcript/ISA audit](transcript-isa-j.md) reports [six independent QEMU register/PC comparisons, 21 rejected native statement/state mutations with an honest control, and 28 halt-boundary cases](transcript-isa-j.md). Across three seeds, [Keccak retires 7038 instructions and Merkle 32651–32653; none halts at 4096](transcript-isa-j.md). Merkle's five SHA calls process seven compression blocks. Current guest overruns do not prove universal impossibility; no commission dispute is established. Root owns the Geth/Jolt references and full claim ledger.

| Active Runtime role | Actual worker | Sandbox |
|---|---|---|
| Budget public-interface completeness | `s2:s5` | `sandbox-b1ce8333a218` |
| Repaired matched pair and tensor audit | `s2:s3` | `sandbox-969005afa8b0` |
| Faithful Keccak/Merkle cost repair | `s2:s4` | `sandbox-20503f9e212d` |

All actor IDs have prefix `magnetar-rust-sandbox-20261031j:`. Followups were admitted with serialized spawn calls. After the original budget worker settled, three concurrent live workers were restored by [spawn receipt 15](../../artifacts/verify-growth/lead-j/followup-registration.json.md). All use the mounted Codex/OpenAI/gpt-6.1-sol/xhigh/subscription profile, all inputs and canonical skills at every depth. [Followup registration](../../artifacts/verify-growth/lead-j/followup-registration.json.md). All original workers settled, including `s2:s1`/`sandbox-dcb3168e5087`; each complete output was read before its followup. The budget worker confirmed all its report/code/artifact pages written. The [guest construction](guest-fit-j.md) and [interface audit](budget-interfaces-j.md) recorded early state in their actual boxes. All original children recorded state [within 15 minutes](../../artifacts/verify-growth/lead-j/registration.json.md). Root alone monitors the fleet and owns canonical shared source pages.

Lead evidence commits were rebased onto `464ca04`; `82cdbf6`, `6c7bf06`, `fbd4764`, `0027482`, `1b6aa66`, `ae71e73`, `fa11285`, `fd6c07d` preserve arithmetic calibration, baseline checks, budget review and repaired diagnostics. Tool failures and unknown process exit are retained rather than converted to passes. Knowledge locks previously timed out; the [original 184-file packet](routea-j.md) is pushed, with page delivery still unconfirmed. Packet SHA-256: `4d30f4be9cc0a81e2b49f462db84b1189bcbd21dbaff118e6ca2101e749f4514`.

Field/regime, virtual-discharge, exact-one and noninteractive theorem premises remain gated by root's ledger. No full 120-bit security, operator acceptance or cold-reader pass is claimed.

Reader check: prose measured on this working copy; render remains unknown because Chromium is absent. Root owns the final first-screen cold-reader checkpoint.
