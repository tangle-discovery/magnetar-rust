---
kind: evidence
---
# Independently checked inherited-source 2^20 profile

The inherited production source completed a 2^20-row Fibonacci-scale proof in **569.852846 seconds elapsed and 1965.432099 CPU seconds**, with **6.5292 GiB kernel lifetime peak RSS**. The proof is 905332 bytes; its key is 155 bytes. Root independently checked the archived source and binaries, re-executed the trace probe and verifier, and reconciled every stage against the raw sample stream. This is a completed diagnostic of the source before the terminal-binding repair. Performance of the repaired release remains unknown.

The [full stage table](../artifacts/prover-rate/d/profile/profile-report.md) supplies elapsed time, sampled CPU time, sampled peak RSS, work geometry and parallelism for every stage, beside the corresponding paper algorithm. The [paper cost model](../artifacts/prover-rate/d/profile/paper-model.md) gives section references and explains the gaps between the measured construction and the paper. The paper does not publish per-stage milliseconds; none are invented here.

|Dominant interval|Elapsed seconds|CPU seconds, sampled|Sampled process RSS peak, GiB|CPU / elapsed|
|---|---:|---:|---:|---:|
|Virtual Spartan|141.013993|616.32|2.7522|4.371|
|Output tape checks|91.510680|394.55|4.5972|4.312|
|BinaryShout|68.719006|299.10|4.5820|4.353|
|RAM BinaryTwist|65.063270|206.44|3.2819|3.173|
|Register BinaryTwist|46.652543|87.47|3.2670|1.875|
|Subword-store BinaryRouter|41.453887|41.10|4.9610|0.991|
|Mosaic evaluation|36.116036|130.19|2.9426|3.605|

The first four intervals account for 64.28% of CLI elapsed time. Their work is dominated by full-trace reductions, so the next implementation work concerns virtual consumer discharge and the shared evaluation construction. Required construction and security premises gate tuning. Single-thread store work is a later measured candidate; this table alone does not justify a kernel rewrite.

Source is `2df14394bb5985d1d5a8541a771b995ee8f378c9`, with the production tree unchanged from inherited `3d17c0b` and root baseline `fcb98c5`. It used Rust 1.90.0, opt-level 3, thin LTO and four codegen units. The prover SHA-256 is `a434550be8246611d525006c833a2f9c68155226654faa8b7ff38e8f3e9a8bd5`, identical to root's independent baseline build. The [freeze receipt](../artifacts/prover-rate/d/profile/freeze.json.md) and [native metadata](../artifacts/prover-rate/d/profile/e20/native/meta.json.md) retain source hashes, command, ELF, seed, environment and hardware.

The worker host was AMD EPYC-Genoa under KVM, with 16 visible logical CPUs, an 8-CPU quota and a 16 GiB limit. Both thread controls requested eight workers. The guest retired 732652 instructions in 1048576 rows; 315924 rows were halted padding. Its exact seed is `cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2`, with public output `7f511615282440b6`. This is one run with overlapping development controls, without warmup or a median. Stage CPU and RSS are sampled, and stage RSS is a lower bound on the continuous peak. Thread presence is not simultaneous execution.

Nominal throughput is 1840.082 trace cycles/s, or 1285.686 retired instructions/s. The paper's Fibonacci 2^20 row reports 7.54 million cycles/s on different hardware and under different security, occupancy and stopwatch premises. No hardware normalization or implementation speedup follows. The 7.2 million cycles/s primary bar at 2^22 is unchanged. The historical opt-level 3 setting is confirmed; the historical 1.92x-per-doubling and roughly 1000x statements remain unvalidated on a matched current workload. One scale point cannot settle growth.

Run `python3 benches/prover-profile/restore_d.py`, then `python3 scripts/check-historical-profile-d.py` from the repository. Expected output is `HISTORICAL_PROFILE_RECHECK_PASS`. The [root receipt](../artifacts/root-d/profile-recheck/receipt.json.md) records 1470 source-blob checks, binary and input hashes, the independently re-executed trace, conserved stage totals, honest verification and four rejection controls. Timing is reconciled from the original worker measurements rather than independently remeasured. Program-free working-directory verification is not an OS file-access jail. Established full-system security remains zero pending the declared construction and theorem obligations; this diagnostic does not pass the outside success check.
