---
kind: evidence
---
# Repaired Route A controls and growth

Keep soundness repairs ahead of optimization. The repaired native build passes bounded proof and rejection controls. Replay of the lead’s completed large proof is still required for the verifier growth decision.

Repaired-source 256x growth: UNKNOWN pending completed matched proofs

Actual worker `magnetar-rust-sandbox-20261031j:s2:s3`, sandbox `sandbox-969005afa8b0`, branch `runs/magnetar-rust-sandbox-20261031j/sandbox-969005afa8b0`. Native source is frozen at `464ca04`; initial checkout `e516379` and evidence commit `85c79b7` have no native source difference. The lead ref remains `sandbox-affb2d3602b8` at `ae71e73` when checked.

Executed: offline locked release build; `scripts/selfcheck.sh` with 14 PASS, 0 FAIL, 0 SKIP; native current-binding; honest/modified-proof/wrong-output/cross-key/exact-budget controls at 2¹² and 2¹⁴; the 23-command strict-budget table; and 21 malformed framing controls. Changing both the serialized request and verifier flag reaches transcript verification and rejects with `RoundSumMismatch`.

| Rung | Requested ceiling | Retired instructions | Unpadded virtual rows | Padded rows | Proof bytes |
|---|---:|---:|---:|---:|---:|
| 2^12 | 4096 | 3141 | 3142 | 4096 | 544960 |
| 2^14 | 16384 | 11727 | 11728 | 16384 | 682744 |
| 2^20 | 1048576 | 732652 | 732653 | 1048576 | UNKNOWN |

[Raw receipts](../../artifacts/verify-growth/routea-repaired-j/assessment.json.md) give 4× padded-trace proof growth 1.252833235× (bar ≤2×). The large/small retirement ratio is 233.254377587×; padded-trace ratio is 256×. Large dimensions come only from native execution and deterministic geometry, without producing a proof.

| Native command | Wall seconds | CPU seconds | Peak RSS bytes |
|---|---:|---:|---:|
| build | 0.099608730 | 0.100478 | 36192256 |
| selfcheck | 3.813984834 | 4.921516 | 58245120 |
| e12-prove | 5.036131246 | 11.111963 | 315383808 |
| e14-prove | 13.825596786 | 35.457935 | 1127186432 |
| e12-honest | 0.055518992 | 0.055091 | 30584832 |
| e14-honest | 0.057486504 | 0.056843 | 30584832 |

Each honest verification above is one control sample. Selfcheck’s fast guest retires the same short execution at its different requested ceilings, so its printed time ratio cannot settle growth for a 256× proof trace. Verification used a program-free working directory, without an OS file-read-denial jail. RSS is the wait4 high-water value, which can include an inherited process floor.

Actual host `922dc1b72d6d`: AMD EPYC-Genoa, 12 visible CPUs, affinity/cpuset 0–11, CPU quota `800000 100000` (8 cores), memory cap 17179869184 bytes, `MAGNETAR_THREADS=6`. Compiler: Rust 1.99.1, LLVM 23.1.1; Cargo 1.99.1; release opt-level 3, thin LTO, 4 codegen units, panic abort. Exact compiler receipts and full source/native/ELF/proof/input hashes are in the linked receipts.

Exact input seed: `c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222`. The fixed budget-table guest ignores input and used its unchanged `bytes(range(32))` control seed.

Tensor source check: the extracted production terminal function equals an independent materialized row calculation for dimensions 0 through 12, including zero and subspace query points and F256 coordinates; 12 changed-coordinate controls differ. Per query with k variables, the source calls 2k+2 F256 multiplications, 2k+1 F256 additions, k K multiplications, k K squarings and k K additions. There are no terminal inversions or materialized rows. For the actual G schedules, total F256 multiplications are 3,874 at the small rung and 11,026 at the large geometry. These are terminal-function method counts, excluding initialization, field internals, Merkle work, other stages and retained Lagrange ROM/RAM0 openings; they predict no full timing ratio.

Historical attribution stays limited: unsafe-baseline wall ratio 0.859242 and warm ratio 1.150718 belong to source `837d34a`. rc3 `112c265` predates Route A; rc4 `2adaf6d` contains its tensor mechanism, but surviving scale proofs were committed later. Exact historical binary hash, hardware identity and artifact build receipt remain unknown. No rc3/rc4 speedup or repaired-source timing is inferred.

Reproduce the executed scope from the repository root, using a fresh output path for the first command and removing no preserved evidence:

```sh
PATH=/nix/profile/bin:$PATH python3 artifacts/verify-growth/routea-repaired-j/remeasure.py --out artifacts/verify-growth/routea-repaired-j/rerun-bounded --phase bounded
```

Exact subprocess argv, seed, cwd, resources, stdout hashes and raw wall/CPU/RSS live in the [assessment](../../artifacts/verify-growth/routea-repaired-j/assessment.json.md). Variant code: [receipt driver](../../artifacts/verify-growth/routea-repaired-j/native-receipts.py.md), [controls](../../artifacts/verify-growth/routea-repaired-j/remeasure.py.md), [source extraction](../../artifacts/verify-growth/routea-repaired-j/source-accounting.py.md), [native dimensions](../../artifacts/verify-growth/routea-repaired-j/dimensions.rs.md), [decoder controls](../../artifacts/verify-growth/routea-repaired-j/decoder-controls.py.md).

Failed route retained: the first receipt harness expected 19 passes, while the real selfcheck passed all 14 stages; correcting only that assertion allowed the bounded run to finish. Knowledge read recovery reported a running receipt, and the initial page was subsequently read back. Root owns the theorem, claim ledger, canonical sources and promotion. No shared field/hash/transcript/PCS or c3 edits were made.
