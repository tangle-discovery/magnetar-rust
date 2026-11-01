---
kind: evidence
---
# Repaired source 2^20 diagnostic

Complete native receipt and separate honest verification PASS. CLI wall 521.621353 s; kernel CPU 2074.361523 s; lifetime kernel maxRSS 6842108 KiB. Proof 1111412 B; VK 155 B; process CPU/wall 3.977. Full established security remains 0 bits. All required gaps remain open.

Frozen source 3b2c9373b4f8b1913701ceb8daf52e09195400cd, crates tree 4d9305f3add6a6067c7bc882bf409329feeb8e73; production matches root terminal repair 442edfac066b3a0321770fbd220f60770e9b51fd. Prover SHA256 fafc14efd6bb14af31f3fd85c1a7eeb3f0b3d6ac28a28396d18cc1be6683fe15. Rust 1.90.0 compiler SHA256 e6abf55ab1859e7c990be77fd593f51661ea99fb2fde626ae9f4108aaa34e7fa; opt-level 3, thin LTO, four codegen units. [Freeze](freeze.json.md), [metadata](e20/native/meta.json.md), [receipt](e20/native/final.json.md), [assessment](e20/assessment.json.md) and [work](e20/trace-work.txt.md).

Host a7dfd162253e; AMD EPYC-Genoa, x86_64 KVM, affinity 0–15, 8-CPU quota, 16 GiB memory limit. Eight workers requested for both pools. No selfcheck, build or synthetic control overlapped this full profile. One run; no warmup or median. Baseline hostname and branch Sandbox identity differ; physical-host continuity is unverified. Same CPU name and quota do not qualify a matched-host speedup.

The exact baseline Fibonacci-scale ELF and 32-byte seed produced 732652 retired RV64I instructions, 732652 active micro rows and 315924 halted rows in T=1048576 (69.8711% occupancy). Seed cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2; output 7f511615282440b6. The contracted short Fibonacci ABI and paper application calibration are separate workloads.

|Stage|Wall s, arrival|Sampled CPU s|Sampled RSS KiB|CPU/wall|Threads present|Work geometry|Paper algorithm|
|---|---:|---:|---:|---:|---:|---|---|
|guest_exec|0.169250|0.110000|143000|0.650|7|732652 retirements; 315924 halted rows|Execution/trace; paper §6.1 end-to-end scope|
|build_vs|10.820712|10.590000|746740|0.979|1|T × 4096 logical witness bits|Dual SIMD R1CS, shared witness (§5.1)|
|prepare_pcs|28.066770|69.380000|6842748|2.472|17|59 components; 7281311808 component bits; 2^26 F128 slots|Pack 128 bits/slot; disjoint subcubes (§§4.3,5.2)|
|prove_vs|98.246757|654.620000|2881500|6.663|9|T=2^20; binary nnz 7454/7336/811; field nnz 68/3138/192|Two outer sumchecks, shared inner and per-segment claims (§5.3)|
|twist_regs|43.245337|97.230000|3421292|2.248|9|T rows; 32 registers; two reads/one write|BinaryTwist: linear work in T at fixed widths (§4.4)|
|twist_ram|67.600741|217.980000|3428008|3.225|9|T rows; 27 address bits; one read/one write|BinaryTwist memory consistency (§4.4)|
|tape|85.477570|416.350000|4816128|4.871|17|T rows; 32 input/8 output bytes|Explicit public I/O consistency; no separate paper stopwatch|
|scan|19.910775|39.400000|3321888|1.979|9|T rows; one-cell scan|Implementation I/O memory-consistency link|
|state|3.921955|3.880000|2914516|0.989|9|T rows; entry/final and adjacent-state checks|Next multilinear extension and continuity (§5.1 Remark 4)|
|shift|23.811078|72.770000|3011764|3.056|17|T rows; fixed word/routing dimensions|BinaryRouter sparse public routing; logarithmic rounds (§5.4)|
|store|43.105260|43.020000|5197816|0.998|9|T rows; four store widths|BinaryRouter with byte-offset claims (§5.4)|
|shout|56.896422|315.040000|4293328|5.537|17|T rows; ROM address dimension 6|BinaryShout lookup and exact-one refinement (§4.4)|
|assemble|0.076336|0.080000|2831828|1.048|9|10 protocol sections plus exact-request section|Lift and batch committed evaluations (§5.2)|
|pcs|40.094942|133.730000|3083744|3.335|17|2^26 F128 slots; dims [(20,6),(16,4),(12,4)]; S149/rho1/8|Batching, ring switching, Ligerito; disclosed terminal vector (§5.2)|
|rom_open|0.044678|0.040000|611052|0.895|17|Preprocessed ROM table|Additional current evaluation argument; total-one gap open|
|ram0_open|0.012731|0.020000|611432|1.571|16|Preprocessed initial RAM table|Additional current evaluation argument; total-one gap open|
|serialize|0.000953|0.000000|611744|0.000|9|Mosaic encoding; remaining encoding follows marker|Canonical encoding; no paper stage milliseconds|
|cli_tail_selfverify_io|0.119087|0.121523|612016|1.020|9|Remaining encoding/framing, self-verification, writes|Outside an exact internal proof-generation stopwatch|

Largest intervals: prove_vs 98.247 s, tape 85.478 s, twist_ram 67.601 s, shout 56.896 s.

The interval after witness/relation construction through Mosaic serialization is 510.512304 s. It is an internal marker interval; an exact paper-equivalent proof-generation stopwatch remains UNKNOWN. Paper §6.1 proving time excludes guest execution and trace construction; end-to-end includes them. This CLI timer includes launch/metadata overhead, CLI setup, self-verification and writes. Its nominal rate is 2010.224 trace cycles/s, or 1404.567 retired instructions/s.

Stage CPU comes from process counters sampled every 20 ms, with 10 ms kernel ticks. Wall windows use top-level marker arrivals; nested Spartan/C3 clocks overlap and printed deltas cannot be added. Pipe and scheduling delays blur boundaries. Stage RSS values are asynchronous sample lower bounds for whole-process resident memory, including retained data; exact continuous stage peaks remain UNKNOWN. Linux proc RSS is approximate and may differ from kernel wait4 maxRSS. Thread presence is separate from simultaneous execution.

Sampled lifetime peak minus kernel peak: 640 KiB. External sampler CPU: 10.738624 s, excluded from prover CPU. Stage wall and CPU sums conserve kernel lifetime totals. Work units are source geometry, not measured multiplication totals.

[Terminal ledger](terminal-ledger.json.md): baseline 905332 B -> repaired 1111412 B, delta 206080 B, entirely Mosaic. G schedule changes from [(20,6),(15,5)] to [(20,6),(16,4),(12,4)]; its Ligerito bytes are 502624 -> 710016, including 131072 terminal bytes. ROM changes from [(1,6)] to [(0,7)] and 18560 -> 17216 B; RAM0 is 8992 -> 9024 B. ROM and RAM0 each disclose 32 terminal bytes. Baseline schedule selection priced all 149 queries even on fully revealed small tables; repaired selection caps that count to actual rows, shortening ROM. The initial report failed by applying the repaired selector to baseline data; that failed command is preserved. The three terminal ranges have hashes and each modified-terminal proof rejects. This repairs a local binding check; extractor, joint PCS, virtual consumers, composition and NI premises remain open.

[Paper cost model](paper-model.md) maps corresponding algorithms. The mounted Setty paper, ePrint 2026/2423 revised 2026-10-15, uses 12 M4 Max performance cores and 128 GiB, warmup then median of three, at 120-bit premises. Table 3 Fibonacci is 7.54M cycles/s at 2^20 and 8.73M at 2^22. Per-stage paper milliseconds and hardware normalization are unavailable. Commission target stays 7.2M cycles/s with all premises. Current 2^22 remains UNKNOWN.

Checks PASS: offline locked release build; selfcheck 14/0/0; fresh current-binding; full synthetic fixture and 19 degraded accounting controls; native collector controls; occupied native gate; full receipt reconciliation; separate honest verification; modified proof/output, different program key/request and three modified-terminal rejections. Verifier receives key/proof/public files only, from a directory without a guest; this is working-directory isolation, not an OS read-denial jail.

S149/rho1/8 arithmetic remains conditional, established full-system bits 0. Required gaps gate tuning; root retains all shared production seams. rc3opt3, 1.92x and 1000x remain historical pending bound-workload validation. c309bb08b9af remains open. Root independently integrates and measures; no release or promotion claim.

Rerun from repo: `python3 benches/prover-profile/assess_d.py --out artifacts/prover-rate/d/profile/repaired-442edfa --no-overlap --host-continuity-unverified`, then `python3 artifacts/prover-rate/d/profile/repaired-442edfa/report_repaired.py`. Expected SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID and REPAIRED_WIRE_ACCOUNTING_PASS. Restore encoded immutable artifacts first if absent.
