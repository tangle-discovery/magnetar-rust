---
kind: evidence
---
# Packed-VS field-call comparison

Candidate3e0f34ec and its exact parent86f390bf produce byte-identical VS proofs and claims on the author's32-byte range seed000102...1f, Fibonacci-scale E16,65536 rows and46057 retirements. All four high-limb outer/inner/segment/witness rejection controls pass in each run. This is VS-stage-only accounting, excluding the rest of C3/PCS; instrumented time is not release speed.

|Measured source-path class|Baseline|Candidate|Candidate minus baseline|
|---|---:|---:|---:|
|f256_mul_calls|850,632,030|850,566,495|-65,535|
|k_mul_calls|3,006,118,127|3,005,921,522|-196,605|
|base_backend_generic_products_inclusive|3,006,122,223|3,005,925,618|-196,605|
|backend_nontrivial_products|250,638,446|250,441,844|-196,602|
|f256_arg_zero|806,223,894|806,223,894|0|
|f256_arg_one|13,248,527|13,248,526|-1|

The observed65,535-call F256 reduction equals one fewer length-65,536 multilinear fold. The matching196,605 nested K-call reduction is independently counted, not added to F256 counts. Nontrivial backend means neither operand0 nor1. The806,223,894 zero-operand F256 calls are unchanged. Packed binary matvec work can affect XORs, loads and memory traffic outside generic multiplication counts; this small call-count reduction alone does not predict the candidate's speed. No benefit is inferred from instrumented wall times or historical hosts.

Both builds use isolated checkout/target directories and identical feature-gated counter source; all thread/snapshot/stage/whole counts conserve, with overflow detection. The frozen clean joint-v5E20 binary remained untouched, and both count jobs ran only after its473.069782s timing completed. Source changes are owned by s0:s6; root retains C3 and shared field/hash/transcript integration. No production source was edited or integrated on the profile author's branch. Fullsystem established0/target120 and inherited required claims remain OPEN.

Exact raw snapshots, source overlay, binary/compiler inputs and canonical proof/claim hashes are retained with comparison.json and the reproducible benches/prover-profile/packed_vs_counts.py. This workload has a different seed and transcript from the CDB-seed full-C3 profile; no counters are substituted between them.
