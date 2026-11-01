---
evidence_artifacts: [benches/tape-publicio-bytes.py, artifacts/proof-size-d/tape-bytes/joint-v5-recheck.json, artifacts/proof-size-d/tape-bytes/joint-v5-small-leaves.csv.gz.b64]
rerun_command: [python3, benches/tape-publicio-bytes.py, --repo, ., --proof, artifacts/root-d/totalpcs-matched-binding-native/proof.bin, --vk, artifacts/root-d/totalpcs-matched-binding-native/vk.bin, --compare-proof, artifacts/root-d/post-terminal/matched-binding/proof.bin, --compare-terminal-v4, --out, /tmp/tape-bytes-recheck.json]
rerun_expect: "TAPE_JOINT_BYTES_PASS raw_bytes=680412 e16_Tape_MODEL=35564 e16_Mosaic_MODEL=662384 security=0/120"
---

# Exact joint-v5 bytes; unchanged-polynomial Tape construction

The executable `benches/tape-publicio-bytes.py` independently partitions the retained small joint proof **680,412 B** into **3,135 contiguous ranges** with zero remainder. Its exact comparator is **504,564 B**; all **+175,848 B** belongs to Mosaic. These are the earlier 512-row/258-retirement controls, not a new 2²⁰ proof. Structural refusals cover truncation, extension, wrong magic, wrong joint tag and corrupt outer length. Cryptographic honest/rejection observations retain their original receipts; this parser does not verify field identities or Merkle authentication.

| Small matched proof | v4 B | joint-v5 B | Delta B |
|---|---:|---:|---:|
| All non-Mosaic sections plus outer frame | 217,740 | 217,740 | 0 |
| Mosaic | 286,824 | 462,672 | +175,848 |
| Full proof | 504,564 | 680,412 | +175,848 |

The literal codec delta is F128 **+152,576**, F256 **−14,880**, Merkle paths **+38,144**, roots **+32**, codec tags **+16**, u32 metadata **−40**. The F256 change separates disclosed terminal oracles **−15,424**, round coefficients **+576**, and final scalars **−32**. The extra F128 rows and paths belong to the new shared terminal schedule. This is the joint protocol transition; it is not a Tape codec win.

The source-bound 2¹⁶ MODEL predicts Tape **35,564 B** before and after construction: **1,036 B** internal codec metadata plus **34,528 B** F256 payload. The nine sumchecks, degrees, 170 finals and D4 remain identical. Replacing exactly nine `sc_prove` call sites restores the preceding source byte for byte; the checker enforces this against Git, together with seven exact codec/layout source hashes. Root's source `61bb34e166db5547b8b552f0b1f8ac85460f258a`, retained by receipt commit `7a3b293b`, binds one frozen executable and two modes. Both arms report full proof **957,404 B**, SHA256 `a05e97f57018dc17ce444fe020f2aeec5e56a77f6a1d0df7f931f7dd17e99ccc`, identical key/public instance and honest/changed-proof/changed-budget gates. These root receipts were independently read; the raw 2¹⁶ files remain unavailable here, so byte equality and speed measurements remain root-attributed. No duplicate prove or counter run was launched.

The 2¹⁶ G registry remains **59 components**, **455,082,048 allocated component bits**, log29 capacity **536,870,912 bits**, and **81,788,864 bits** outside the component blocks. Execution occupancy is root-receipted **46,057 active / 65,536 rows**, with **19,479 halted**; these are not bit population counts. The complete registry includes dyadic offsets, suffixes, code collisions and local-coordinate identities. It preserves the current W, Tape, scan and other bindings.

Joint source packed logs are **[22,7,6]**, with top schedules **[(16,6),(12,4)]**, **[(0,7)]**, **[(0,6)]**. Top folded volumes are **[65,536,1,1] F256**, occupying **65,538 / 131,072** slots of the joint log17 table. The shared terminal has packed log18, schedule **[(12,6)]**, 149 queries at rate1/8, and **356,352 B**. The complete joint evaluation is **627,336 B**; three reductions total **35,008 B**, plus cmG/tag40, give Mosaic **662,384 B**. This matches the root section receipt. Its v4-to-v5 MODEL delta **77,416 B** is F128 **+76,288**, F256 **+1,152**, tags **+16**, metadata **−40**; paths and roots have zero net change. Root's old 879,988 B versus joint 957,404 B is a separate transition from the later zero-byte Tape construction.

The original small proof source and commands remain in `artifacts/root-d/totalpcs-matched-binding-native/receipt.json`; compiler identity is not upgraded by a fresh Python parse. Root's 2¹⁶ freeze records rustc1.90.0/LLVM20.1.8, prover SHA `8b8fdd9b0efa37543cd2c12d5354b0f6f44493044b646e4e765869a1adabff85`, ELF SHA `186a1deb7794876582f7586e2579e50138f38af2c6a3b4b81de72a9ba7178165`, input SHA `5839d51368fb6e82de43e3279a40cdd915b3f6fe79dce5d6e76b8a9fce054272`, host947a2fce6346/AMD EPYC-Genoa, eight-CPU quota, affinity0–11 and16GiB cap. Compiler-file hash remains UNKNOWN in this freeze.

Next eligible route: supply retained root `tape-legacy-e16/proof.bin`, `tape-contracted-e16/proof.bin` and shared `vk.bin`; run the executable with `--proof`, `--compare-proof` and `--vk`. Bind the raw digest to the recorded source/workload before promoting the equality. Reprice Consumer's a1 repair after its concrete source/interface lands. Current ECOUT full-a1 authentication and1..8 range, multi-oracle extraction, NI/compiler/extractor applicability, required regimes and `c309bb08b9af` remain open. No full ABI certificate; established security **0**, target **120**. No repaired-source 2²⁰ size assertion.
