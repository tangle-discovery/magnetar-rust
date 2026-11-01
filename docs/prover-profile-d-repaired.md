---
kind: evidence
---
# Current release 2^20 stage profile: terminal-v4

The exact terminal-v4 production build completed the Fibonacci-scale 2^20-row diagnostic in **521.621353 seconds elapsed and 2074.361523 CPU seconds**, with **6842108 KiB (6.5251 GiB) kernel lifetime peak RSS**. Proof: **1111412 bytes**; verifying key: **155 bytes**. Source3b2c937 matches production442edfa. Root independently checked1472 historical Git source blobs, every archived binary/input/proof hash, the matching independent root release build, the re-executed trace and conserved raw stage accounting. Honest verification and seven rejection controls passed. Full-system established security remains0,target120; this is a diagnostic with required gaps.

Source commit: `3b2c9373b4f8b1913701ceb8daf52e09195400cd`; crates tree `4d9305f3add6a6067c7bc882bf409329feeb8e73`. Rust1.90.0, opt-level3, thin LTO, four codegen units. Prover SHA256 `fafc14efd6bb14af31f3fd85c1a7eeb3f0b3d6ac28a28396d18cc1be6683fe15`; verifier SHA256 `46e772952048b16c9f1579a0825da2bb9d3a703afc6c6860f9ef495e11a4cd1b`. [Freeze](../artifacts/prover-rate/d/profile/repaired-442edfa/freeze.json.md), [native metadata](../artifacts/prover-rate/d/profile/repaired-442edfa/e20/native/meta.json.md), [kernel receipt](../artifacts/prover-rate/d/profile/repaired-442edfa/e20/native/final.json.md), [root recheck](../artifacts/root-d/profile-repaired-recheck/receipt.json.md).

The proving host was a7dfd162253e, AMD EPYC-Genoa under x86_64 KVM, affinity0–15, an8CPU quota and16GiB limit. Both worker controls requested8. No build, selfcheck or synthetic controls overlapped this full run. This is one run without warmup or median. Physical continuity with the earlier host is unverified; the time difference is not a matched-host speedup.

The unchanged Fibonacci-scale ELF SHA256 is `a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66`. Seed: `cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2`; public output: `7f511615282440b6`. It retires732652 RV64I instructions, with315924 halted rows in1048576 trace rows (69.8711% active). This is distinct from both the short commission ABI workload and the nearly fully occupied verifier ladder. Exact argv and environment are in native metadata.

|Stage|Elapsed seconds|Sampled CPU seconds|Sampled RSS peak KiB|CPU / elapsed|Maximum threads present|Bound work units|Paper cost model|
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
|pcs|40.094942|133.730000|3083744|3.335|17|2^26 F128 slots; dims [(20,6),(16,4),(12,4)]; S149/rho1/8|Batching, ring switching and terminal-bound Ligerito (§5.2)|
|rom_open|0.044678|0.040000|611052|0.895|17|Preprocessed ROM table|Additional current evaluation argument; total-one gap open|
|ram0_open|0.012731|0.020000|611432|1.571|16|Preprocessed initial RAM table|Additional current evaluation argument; total-one gap open|
|serialize|0.000953|0.000000|611744|0.000|9|Mosaic encoding; remaining encoding follows marker|Canonical encoding; no paper stage milliseconds|
|cli_tail_selfverify_io|0.119087|0.121523|612016|1.020|9|Remaining encoding/framing, self-verification, writes|Outside an exact internal proof-generation stopwatch|

Virtual Spartan, tape, RAM and Shout account for59.09% of elapsed time. They remain the structural redesign priorities after their required consumer/field/semantic regimes are settled. The paper supplies algorithmic costs, not stage stopwatches. Logical bits/nonzeros describe work geometry; measured field-operation totals remain unknown. [Paper model](../artifacts/prover-rate/d/profile/repaired-442edfa/paper-model.md).

Wall intervals use successive top-level marker arrivals; nested timing clocks overlap. Pipe/scheduler delay blurs stage boundaries. CPU is sampled at20ms with10ms kernel ticks; stage RSS is an asynchronous lower bound on the continuous peak and includes retained process memory. Exact continuous stage peaks remain unknown. The sampled lifetime peak exceeds the wait4 lifetime counter by640KiB; Linux counters differ. Sampler CPU10.738624s is excluded from prover CPU. Thread presence differs from simultaneous execution. The510.512304s internal interval after witness/relation construction through Mosaic serialization is not an exact paper-equivalent proving stopwatch. CLI wall includes launch/setup, remaining encoding, self-verification and writes.

|Matched protocol byte accounting|Inherited source|Terminal-v4 source|Change|
|---|---:|---:|---:|
|Whole proof|905332|1111412|206080|
|G Ligerito opening|502624|710016|207392|
|ROM Ligerito opening|18560|17216|-1344|
|RAM0 Ligerito opening|8992|9024|32|

All206080 added bytes are in Mosaic; every other section length and the public instance agree. G changes schedule to[(20,6),(16,4),(12,4)] and reveals131072 terminal bytes. ROM and RAM0 each reveal32 terminal bytes; capping fully opened small tables shortens ROM. Root independently walked the wire lengths, checked all terminal ranges/hashes, and repeated three corresponding rejection controls. The original schedule-prediction failure is retained in the worker evidence. This is a correctness repair cost. It is not a size gain or security certificate.

A separate root-host verifier measurement on947a2fce6346 used one excluded warmup and three fresh measured native children: median elapsed **72.878ms**, median CPU **72.603ms**, maximum RSS **16864KiB**. It used the same frozen verifier/proof/key, with an explicit kernel EACCES canary denying the original guest. A small native launcher avoids inheriting Python's RSS high-water mark. This includes verifier exec/startup/parse/checking and is measured on a different host from proving; it is not the paper's in-process verifier timer. [Native receipt](../artifacts/root-d/profile-repaired-recheck/verifier-native.json.md).

The nominal CLI rate is2010.224 trace cycles/s, or1404.567 retired instructions/s. The mounted Magnetar paper(ePrint2026/2423,revised2026-10-15,SHA25696825dd7fd017cdd318bc16cf2d162020ab4cee288f03e9ed7a859c1b369be07) reports7.54million Fibonacci cycles/s at2^20, on12M4Max performance cores with128GiB, warmup then median-of-three at120-bit premises. Commission targets remain7.2million cycles/s at2^22 and about599KiB/11–13ms/~6GiB at paper scale. Hardware, occupancy, stopwatch and unclosed security/construction premises differ. No normalization or paper-bar qualification follows. Current2^22 results remain unknown.

Historical rc3 opt-level3 is confirmed from its Cargo settings. Its1.92x-per-doubling and roughly1000x diagnosis has not been remeasured on a matched bound-workload ladder. One new scale point does not settle growth; disputec309bb08b9af remains open. The earlier569.852846s/1965.432099CPU/905332B profile remains a pre-terminal diagnostic, not a current performance value.

Required gaps include uncommitted virtual consumers, one total PCS evaluation, full reduction/extraction/Fiat–Shamir composition, strict4096 instruction guest fit, and the newly identified32bit ABI RAM-address projection. S149/rho1/8 query arithmetic is conditional. The sampled execution lies in the profiled workload's observed address regime; it is not a full ISA certificate. [Memory regime](../review/memory-address-audit-d.md), [current soundness](SOUNDNESS-CURRENT.md).

Restore archives with `python3 artifacts/prover-rate/d/profile/repaired-442edfa/archive_repaired.py restore`. Independently recheck with `python3 scripts/check-historical-profile-d.py --repaired`, expected `REPAIRED_PROFILE_RECHECK_PASS`. The separate confined verifier measurement is `python3 artifacts/root-d/profile-repaired-recheck/measure-verifier.py`; it compiles the small native launcher and records fresh trials. Root reconciles worker timing rather than independently reproving the original timed run. The worker's final35page/7.3MB publication has an unresolved timeout; do not duplicate that mutation. Root publishes this compact independent account separately.
