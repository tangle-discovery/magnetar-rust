---
kind: evidence
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-assessment.json.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence-index.json.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/reconstruct.py.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part000.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part001.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part002.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part003.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part004.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part005.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part006.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part007.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part008.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part009.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part010.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part011.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part012.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part013.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part014.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part015.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part016.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part017.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part018.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part019.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part020.b64.md", "pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/final-evidence.part021.b64.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; p=Path('pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/reconstruct.py.md'); s=p.read_text().split('```python\\n',1)[1].rsplit('```',1)[0]; exec(compile(s,str(p),'exec'),{'__name__':'__main__'})", "--out", "repaired-routea-replay"]
rerun_expect: "REPAIRED_CAPSULE_RECONSTRUCTED_AND_REPLAYED"
---
# Repaired Route A controls and growth

The repaired native verifier passes the fixed growth bar: **0.769728× process wall time and 1.161741× warm compute time for 256× padded proof trace**, both below 8×. Keep root’s required soundness repairs ahead of optimization. This result covers the executed matched pair and rejection controls.

Repaired-source 256x growth: PASS on completed matched proofs (wall 0.769728142×; warm 1.161740558×).

Actual worker `magnetar-rust-sandbox-20261031j:s2:s3`, sandbox `sandbox-969005afa8b0`, branch `runs/magnetar-rust-sandbox-20261031j/sandbox-969005afa8b0`. Native source is frozen at `464ca04`; initial checkout `e516379` and evidence commit `85c79b7` have no native source difference. The lead’s `fa11285` records interruption with no large proof and assigns recovery here. Its small proof was imported and hash-checked; the missing large proof completed locally before paired verification.

Executed: offline locked release build; `scripts/selfcheck.sh` with 14 PASS, 0 FAIL, 0 SKIP; native current-binding; honest/modified-proof/wrong-output/cross-key/exact-budget controls at 2¹², 2¹⁴ and 2²⁰; the 23-command strict-budget table; and 21 malformed framing controls. Changing both the serialized request and verifier flag reaches transcript verification and rejects with `RoundSumMismatch`.

| Rung | Requested ceiling | Retired instructions | Unpadded virtual rows | Padded rows | Proof bytes |
|---|---:|---:|---:|---:|---:|
| 2^12 | 4096 | 3141 | 3142 | 4096 | 544960 |
| 2^14 | 16384 | 11727 | 11728 | 16384 | 682744 |
| 2^20 | 1048576 | 732652 | 732653 | 1048576 | 914816 |

[Raw receipts](../../artifacts/verify-growth/routea-repaired-j/final-assessment.json.md) give 4× padded-trace proof growth 1.252833235× (bar ≤2×). The large/small retirement ratio is 233.254377587×; padded-trace ratio is 256×. Native execution supplies unpadded virtual counts; the completed proof header independently pins retirement, requested ceiling and padded dimension.

| Native command | Wall seconds | CPU seconds | Peak RSS bytes |
|---|---:|---:|---:|
| build | 0.099608730 | 0.100478 | 36192256 |
| selfcheck | 3.813984834 | 4.921516 | 58245120 |
| e12-prove | 5.036131246 | 11.111963 | 315383808 |
| e14-prove | 13.825596786 | 35.457935 | 1127186432 |
| e12-honest | 0.055518992 | 0.055091 | 30584832 |
| e14-honest | 0.057486504 | 0.056843 | 30584832 |

Each 2¹²/2¹⁴ honest verification above is one control sample; the matched growth result uses the repeated measurements below. Selfcheck’s fast guest retires the same short execution at its different requested ceilings, so its printed time ratio cannot settle growth for a 256× proof trace. Verification used a program-free working directory, without an OS file-read-denial jail. RSS is the wait4 high-water value, which can include an inherited process floor.


| Matched native result | 2^12 | 2^20 |
|---|---:|---:|
| Median process wall seconds | 0.053236184 | 0.040977389 |
| Median process CPU seconds | 0.052508 | 0.040307 |
| Median wait4 peak RSS bytes | 31981568 | 31981568 |
| Median warm compute ms | 12.18 | 14.15 |

Both proof artifacts were complete before timing: one warm-up plus seven interleaved process samples per rung; three interleaved batches of eight in-process verifications, discarding the first of each batch (21 warm samples per rung). Warm results exclude process startup, file reads and initial key/public parsing; proof decoding inside `verify_c3_for_cycles` remains included. The process result includes those initial costs. The lower large-rung process median is an observation, not an asserted speedup. CPU, scheduling and startup variation limit the process ratio. The large prove took 387.553247 wall seconds, 1534.489862 CPU seconds and 7010385920 peak RSS bytes. Evidence packaging and this worker’s light diagnostics overlapped proving; no paper-rate comparison is claimed.

Small proof SHA-256: `5993fab532242aacba029c84f42919a6f396cb200c240dde98eeca58df09c09d`. Large proof SHA-256: `cb087303c43cf3534f9070b90aed1f2e06c9707e9cfef84cc6ae11a9ebefd40b`. Both retain the repaired eight-byte request frame.

The assessor recomputes medians from raw commands/logs and refuses incomplete or nonfinite evidence. Calibration accepts the known-good bounded run and rejects five degraded receipts. [Assessor code](../../artifacts/verify-growth/routea-repaired-j/assess.py.md); [recovery/replay driver](../../artifacts/verify-growth/routea-repaired-j/recover-pair.py.md). Exact final recheck: `python3 artifacts/verify-growth/routea-repaired-j/assess.py --calibrate --require-pair` prints `REPAIRED_EVIDENCE_ASSESSED_PAIR_PASS`.

Actual host `922dc1b72d6d`: AMD EPYC-Genoa, 12 visible CPUs, affinity/cpuset 0–11, CPU quota `800000 100000` (8 cores), memory cap 17179869184 bytes, `MAGNETAR_THREADS=6`. Compiler: Rust 1.99.1, LLVM 23.1.1; Cargo 1.99.1; release opt-level 3, thin LTO, 4 codegen units, panic abort. Exact compiler receipts and full source/native/ELF/proof/input hashes are in the linked receipts.

Exact input seed: `c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222`. The fixed budget-table guest ignores input and used its unchanged `bytes(range(32))` control seed.

Tensor source check: the extracted production terminal function equals an independent materialized row calculation for dimensions 0 through 12, including zero and subspace query points and F256 coordinates; 12 changed-coordinate controls differ. Per query with k variables, the source calls 2k+2 F256 multiplications, 2k+1 F256 additions, k K multiplications, k K squarings and k K additions. There are no terminal inversions or materialized rows. For the actual G schedules, total F256 multiplications are 3,874 at the small rung and 11,026 at the large geometry. These are terminal-function method counts, excluding initialization, field internals, Merkle work, other stages and retained Lagrange ROM/RAM0 openings; they predict no full timing ratio.

Historical attribution stays limited: unsafe-baseline wall ratio 0.859242 and warm ratio 1.150718 belong to source `837d34a`. rc3 `112c265` predates Route A; rc4 `2adaf6d` contains its tensor mechanism, but surviving scale proofs were committed later. Exact historical binary hash, hardware identity and artifact build receipt remain unknown. No rc3/rc4 speedup or repaired-source timing is inferred.

Reproduce the executed scope from the repository root, using a fresh output path for the first command and removing no preserved evidence:

```sh
PATH=/nix/profile/bin:$PATH python3 artifacts/verify-growth/routea-repaired-j/remeasure.py --out artifacts/verify-growth/routea-repaired-j/rerun-bounded --phase bounded
```

Exact subprocess argv, seed, cwd, resources, stdout hashes and raw wall/CPU/RSS live in the [assessment](../../artifacts/verify-growth/routea-repaired-j/final-assessment.json.md). Variant code: [receipt driver](../../artifacts/verify-growth/routea-repaired-j/native-receipts.py.md), [controls](../../artifacts/verify-growth/routea-repaired-j/remeasure.py.md), [source extraction](../../artifacts/verify-growth/routea-repaired-j/source-accounting.py.md), [native dimensions](../../artifacts/verify-growth/routea-repaired-j/dimensions.rs.md), [decoder controls](../../artifacts/verify-growth/routea-repaired-j/decoder-controls.py.md).

Failed route retained: the first receipt harness expected 19 passes, while the real selfcheck passed all 14 stages; correcting only that assertion allowed the bounded run to finish. Knowledge read recovery reported a running receipt, and the initial page was subsequently read back. Root owns the theorem, claim ledger, canonical sources and promotion. No shared field/hash/transcript/PCS or c3 edits were made.

Portable evidence includes raw receipts/logs, proofs, public statements, keys, guest ELFs, source hashes and the native verifier. [Capsule index](../../artifacts/verify-growth/routea-repaired-j/final-evidence-index.json.md) and [native capsule replay](../../artifacts/verify-growth/routea-repaired-j/capsule-replay.py.md) carry the exact bytes and rerun scope. The initial UNKNOWN and interrupted routes remain preserved in earlier commits. Reader prose was checked; render remains UNKNOWN because Chromium is absent, and root owns cold-reader acceptance.

The capsule is 2759596 bytes, SHA-256 `55ffe9f8f685ca40bdefd1c9d4d564df98cfde4a2aa237109af1adbc3f9b325c`. [Reconstruction code](../../artifacts/verify-growth/routea-repaired-j/reconstruct.py.md) validates every chunk and native binary, replays honest/modified controls and recomputes the archived timing verdict. It was executed from the staged Knowledge root with the declared argv and printed `REPAIRED_CAPSULE_RECONSTRUCTED_AND_REPLAYED`.

Archive chunks: [00](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part000.b64.md) · [01](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part001.b64.md) · [02](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part002.b64.md) · [03](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part003.b64.md) · [04](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part004.b64.md) · [05](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part005.b64.md) · [06](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part006.b64.md) · [07](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part007.b64.md) · [08](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part008.b64.md) · [09](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part009.b64.md) · [10](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part010.b64.md) · [11](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part011.b64.md) · [12](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part012.b64.md) · [13](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part013.b64.md) · [14](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part014.b64.md) · [15](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part015.b64.md) · [16](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part016.b64.md) · [17](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part017.b64.md) · [18](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part018.b64.md) · [19](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part019.b64.md) · [20](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part020.b64.md) · [21](../../artifacts/verify-growth/routea-repaired-j/final-evidence.part021.b64.md).

Code/evidence commits: `85c79b7` (bounded controls and source audit), `cbd2167` (interruption recovery), `a70f6bd` (completed pair and assessment), `332dcc2` (portable capsule and exact Knowledge rerun). All are on this worker’s configured disco ref, with native source unchanged from root `464ca04`.

Publication recovery: the 3,733,397-character atomic proposal returned HTTP 502. A single diagnostic recovery did not return a settled receipt; the final archive was then published in bounded batches. The page remains an evidence/check report; its executed numerical bars are unchanged.

Delivered Knowledge verification: all 22 archive chunks, the index and reconstruction code were read back from Knowledge. The declared argv reconstructed those delivered bytes, verified the complete archive and native verifier, replayed honest/modified proof controls, and independently reproduced both timing ratios. It printed `REPAIRED_CAPSULE_RECONSTRUCTED_AND_REPLAYED`. Publication is confirmed. [Delivery confirmation](../../artifacts/verify-growth/routea-repaired-j/delivery-confirmation.json.md), [raw delivered-page replay](../../artifacts/verify-growth/routea-repaired-j/delivered-knowledge-replay.log.md).
