---
kind: evidence
---
# Current source 2^20 diagnostic

The proof completed and a separate honest verifier accepted it. CLI elapsed time was 569.852846 seconds, kernel CPU time 1965.432099 seconds, kernel lifetime maxRSS 6846388 KiB (6.5292 GiB), proof 905332 bytes and key 155 bytes. Average process CPU/wall was 3.449. This is a diagnostic with required soundness gaps and 0 established full-system security bits.

Source 2df14394bb5985d1d5a8541a771b995ee8f378c9; inherited protocol tree 5d8a9daad3a4860177f9655170b4601b4c5e56e9, unchanged from 3d17c0b. Compiler: Rust 1.90.0, opt-level 3, thin LTO, four codegen units. Prover SHA256 a434550be8246611d525006c833a2f9c68155226654faa8b7ff38e8f3e9a8bd5. [Freeze](freeze.json.md), [native metadata](e20/native/meta.json.md), [kernel receipt](e20/native/final.json.md), [assessment](e20/assessment.json.md), and [work receipt](e20/trace-work.txt.md) bind the identities and numbers. Exact argv is in the native metadata and runner receipt.

Host f2169e384587: AMD EPYC-Genoa, x86_64 KVM, 16 visible logical CPUs, affinity 0–15, 8-CPU cgroup quota, 16 GiB memory limit. Requested MAGNETAR_THREADS=8 and RAYON_NUM_THREADS=8; timing/RSS instrumentation enabled, default mmap policy. Selfcheck overlapped the opening part and small collector controls overlapped VS. This was one run without warmup or median; CPU quota is not a dedicated-core reservation.

The existing Fibonacci-scale ELF retires 732652 RV64I instructions, with 732652 active micro rows and 315924 halted rows: 69.8711% occupancy in 1048576 rows. The exact seed is cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2; output 7f511615282440b6. Program/seed SHA256 values are in the native metadata. This scale guest is separate from the short commission Fibonacci ABI and from the paper's calibrated operation count.

|Stage|Elapsed s|Sampled CPU s|Sampled RSS peak GiB|CPU/wall|Max threads present|Bound work units|Corresponding paper cost model|
|---|---:|---:|---:|---:|---:|---|---|
|guest_exec|0.198812|0.130000|0.1350|0.654|9|732652 retirements; 315924 halted rows|Execution/trace; paper §6.1 end-to-end scope|
|build_vs|10.021699|9.960000|0.7164|0.994|1|T × 4096 logical witness bits|Dual SIMD R1CS, shared witness (§5.1)|
|prepare_pcs|28.298628|65.380000|6.5299|2.310|17|59 components; 7281311808 component bits; 2^26 F128 slots|Pack 128 bits/slot; disjoint subcubes (§§4.3,5.2)|
|prove_vs|141.013993|616.320000|2.7522|4.371|9|T=2^20; binary nnz 7454/7336/811; field nnz 68/3138/192|Two outer sumchecks, shared inner and per-segment claims (§5.3)|
|twist_regs|46.652543|87.470000|3.2670|1.875|9|T rows; 32 registers; two reads/one write|BinaryTwist: linear work in T at fixed widths (§4.4)|
|twist_ram|65.063270|206.440000|3.2819|3.173|9|T rows; 27 address bits; one read/one write|BinaryTwist memory consistency (§4.4)|
|tape|91.510680|394.550000|4.5972|4.312|17|T rows; 32 input/8 output bytes|Explicit public I/O consistency; no separate paper stopwatch|
|scan|17.652221|40.380000|3.1502|2.288|9|T rows; one-cell scan|Implementation I/O memory-consistency link|
|state|3.547052|3.540000|2.7836|0.998|9|T rows; entry/final and adjacent-state checks|Next multilinear extension and continuity (§5.1 Remark 4)|
|shift|19.171096|70.410000|2.8703|3.673|17|T rows; fixed word/routing dimensions|BinaryRouter sparse public routing; logarithmic rounds (§5.4)|
|store|41.453887|41.100000|4.9610|0.991|9|T rows; four store widths|BinaryRouter with byte-offset claims (§5.4)|
|shout|68.719006|299.100000|4.5820|4.353|17|T rows; ROM address dimension 6|BinaryShout lookup and exact-one refinement (§4.4)|
|assemble|0.194638|0.200000|4.1067|1.028|9|10 protocol sections plus exact-request section|Lift and batch committed evaluations (§5.2)|
|pcs|36.116036|130.190000|2.9426|3.605|17|2^26 F128 slots; dims [(20,6),(15,5)]; S149/rho1/8|Batching, ring switching and Ligerito (§5.2)|
|rom_open|0.087393|0.100000|0.9050|1.144|17|Preprocessed ROM table|Additional current evaluation argument; total-one gap open|
|ram0_open|0.021215|0.030000|0.5836|1.414|16|Preprocessed initial RAM table|Additional current evaluation argument; total-one gap open|
|serialize|0.000553|0.000000|0.5824|0.000|9|Mosaic encoding; remaining encoding follows marker|Canonical encoding; no paper stage milliseconds|
|cli_tail_selfverify_io|0.130123|0.132099|0.5828|1.015|9|Remaining encoding/framing, self-verification, writes|Outside an exact internal proof-generation stopwatch|

Stage wall and CPU sums conserve lifetime totals. The four largest intervals are prove_vs 141.01 s, tape 91.51 s, shout 68.72 s, twist_ram 65.06 s; together 64.28% of CLI elapsed. The interval after relation/witness preparation through Mosaic serialization is 559.502212 s. It is a labelled internal interval, not an exact replica of the paper's proving-time boundary.

Wall intervals use successive top-level marker arrivals. Nested C3 and Spartan clocks overlap; adding printed deltas misattributes work. Boundaries include pipe/scheduler delay and instrumentation between marks. Process CPU uses 20 ms sampling and 10 ms kernel ticks; very short stages may have zero sampled CPU. Stage RSS is an asynchronous sample lower bound; exact continuous stage peaks remain UNKNOWN. Kernel wait4 maxRSS is the lifetime counter, not an instantaneous stage value. Sampled lifetime RSS minus kernel maxRSS is 748 KiB; these Linux counters can differ. Thread presence is not simultaneous execution. RSS covers the whole process within each window, including retained data. The external wall timer starts before metadata collection/spawn and ends after wait4, so launch/collection overhead is included. Process CPU excludes the external sampler (10.534686 CPU s), and quota/throttling receipts are retained.

The [paper cost model](paper-model.md) maps source algorithms rather than inventing paper stage times. Current logical bits/nonzeros are work geometry, not measured multiplication totals. Sections 4–5 call for virtual segment discharge and one total PCS argument; both remain open in the active source, alongside field/security composition and noninteractive premises. Security parameters S149/rho1/8 give conditional arithmetic only. Repairs gate tuning.

The [paper](https://eprint.iacr.org/2026/2423) Table 3 Fibonacci rate is 7.54M cycles/s at 2^20 on 12 M4 Max performance cores and 128 GiB, with warmup then median of three, at 120 bits. This diagnostic's nominal CLI rate is 1840.082 trace cycles/s (1285.686 retired instructions/s), an arithmetic rate ratio of 0.000244043 to the published Fibonacci row. Hardware, security premises, occupancy, workload and stopwatch scope differ. No hardware normalization or measured implementation speedup is claimed. Current 2^22 totals remain UNKNOWN; the commission's primary target stays 7.2M cycles/s at 2^22 with all required premises.

rc3 opt-level 3 is confirmed from historical Cargo.toml; its bound workload was not rerun here. Historical 1.92x/doubling and roughly 1000x remain unvalidated on the current bound workload. One new scale point cannot remeasure growth. Dispute c309bb08b9af remains open.

Checks: offline locked release build passed; selfcheck 14 passed/0 failed/0 skipped; current-binding passed. Synthetic accounting accepted a complete fixture and rejected 19 degraded fixtures. Native collection accepted a complete marker fixture and rejected nonzero/own-verdict fixtures. The partial current run was refused by the final assessor before final.json existed. Gate and 2^20 honest proofs both verified; assessment repeated verification without passing a program and checked that modified proof/output, a different program key and a different request reject. This working-directory isolation is not an OS file-access jail. Outside acceptance and promotion remain unassessed.

Recheck retained receipts from repo: `python3 benches/prover-profile/assess_d.py`. Expected `SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID`. Recompute accounting: `python3 benches/prover-profile/reconcile_j.py artifacts/prover-rate/d/profile/e20/native --trace artifacts/prover-rate/d/profile/e20/trace.json --source 2df14394bb5985d1d5a8541a771b995ee8f378c9`. Native reruns use a fresh output directory; preserve existing receipts and frozen executables.
