---
kind: evidence
---
# Tape construction source checkpoint

The current construction is checked at `b78c9f02`: packed execution runs for all nine tape reductions, compact selector suffixes, and exact equality sums on run intervals. Root can review and integrate the owned modules plus the scoped tape-call patch. The verifier, PCS, shared field kernels, parameters, C3 transcript domain and proof format retain their source.

Self metadata identifies actor `magnetar-rust-sandbox-20261101d:s0:s7`, Sandbox `sandbox-cebffae7e3ae`, filesystem incarnation `1c3f4b58-1fa6-4978-a2e2-64859e113901`. The assignment names predecessor `s0:s5` / Sandbox13b4. These identities are distinct. Commits `7a816239`, `b776cd79`, `98ed0011`, `b78c9f02` and `89bb8783` were authored in this sandbox. Root owns the team census and resolves the retained-role mapping. [Self identity](../../artifacts/prover-rate/d/tape-construction/self-identity.json.md)

## Checked result

One explicitly selected diagnostic-2^16 pair uses the same frozen executable, ELF, seed, request and four workers. The trace has 65,536 rows, 42,013 retired instructions, and 23,523 halted rows. [Native result](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md)

| Measured quantity | Legacy tape driver | Current construction |
|---|---:|---:|
| Tape marker wall time | [5.826 s](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) | [0.335 s](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) |
| Whole prover wall time | [50.449 s](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) | [45.532 s](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) |
| Whole prover CPU time | [127.117 s](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) | [111.610 s](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) |
| Whole-process peak RSS | [1,586,996 KiB](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) | [1,586,476 KiB](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) |
| Proof bytes | [948,888](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) | 948,888 |
| Key bytes | [155](../../artifacts/prover-rate/d/tape-construction/intervals16/result.json.md) | 155 |

Proofs are byte-identical. Honest, changed-proof, changed-request and changed-output native controls pass. This is a single source-local pair; it is separate from root's 62.743 s measurement and from the counter author's e928 field-call experiment. Field-call counts remain **UNKNOWN**, and there is no paper-hardware speedup claim.

The locked offline release build, six differential properties, complete tape scenarios, selfcheck (14 PASS, 0 FAIL, 0 SKIP), fresh current-binding and native residual-authentication controls pass. The 5,000-byte native output case also retains identical proofs. [Gates](../../artifacts/prover-rate/d/tape-construction/intervals-gates.log.md), [differential properties](../../artifacts/prover-rate/d/tape-construction/intervals-gates/differential.log.md)

## Construction changes

The baseline already has sparse public selectors and q-first routing drivers. S1t's logical 4096T cube has selector supports 4 and 28; S4c's logical 8192T cube has successor support 31 and corner supports. Those logical sizes are not measured multiplication counts or allocated field arrays. Both S3 products retain the routing support.

The run representation contracts public suffix coefficients by witness-column tuple and computes the original affine cycle-round products on packed-column runs. Execution rows are still read and committed; each residual remains authenticated by current PCS. Carry, length, one-hot, exact public byte and padding constraints retain every original factor final and claim point.

The compact suffix module now keeps each original selector and folded witness factor on its own variables. Its adapter validates the internal compact-engine frame and forwards the original total-round count, original round index, original degree and unchanged coefficients through the shared framing function. It introduces no new transcript message or challenge.

The interval module sums equality weights over a run directly. Traversing the high bits of a prefix adds complete free subcubes whose equality sum is one. An unweighted run uses characteristic-two parity. Dense boundaries retain the dense equality-table path. Full-field and Boolean-point differential checks cover both forms. Packed execution scanning and all final claims remain; only redundant equality materialization is avoided.

No new proof bytes, key bytes, reductions or error terms are introduced. The existing conditional tape degree schedules and direct-check allowances retain their values. Full-system established security remains **0**, target **120**; all inherited required claims and `c309bb08b9af` remain OPEN. Root's proof-size peer should independently review the compact frame adapter, interval identity, routing support, byte accounting and residual claims before integration.

## Native ruler and next decision

`benches/prover-profile/tape_compare.py` requires a complete actual 2^20 bucket by default. `--diagnostic16` explicitly selects a real 2^16 bucket; `--diagnostic-small` labels bounded correctness/construction cases. An undersized default bucket is rejected before proving. The ruler checks the source tree and source/binary fingerprints, copies frozen executables, measures with wait4, requires every tape marker, verifies honest/rejection controls and requires exact proof equality. Counts stay UNKNOWN.

`--assess DIRECTORY --freeze RECEIPT` reassesses completed raw artifacts without launching another prove. Calibration reproduces the saved result and rejects a missing tape marker, inconsistent halt tiling and a wrong source-tree receipt. [Assessment calibration](../../artifacts/prover-rate/d/tape-construction/intervals-assessment-calibration.json.md)

Root chooses independent confirmation and any full-2^20 follow-up. No full-2^20 prove was launched here. Source and benchmark implementation commits are already pushed to this worker's restricted ref. Knowledge submission is unavailable in the served tool set; this small exact proposal is retained for root, rather than retrying unresolved writes.
