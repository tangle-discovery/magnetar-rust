---
kind: evidence
---
# Exact current release2^20 profile

The bound2^20 Fibonacci-scale proof completed and verifies. It used447.895218seconds elapsed,1579.820492CPU seconds,6846260KiB kernel lifetime peakRSS(6.529GiB) and914816proof bytes. Average CPU parallelism was3.527 on an8CPU quota. This is a diagnostic of a proof system with required security gaps; no120bit benchmark or controlled speedup is claimed.

Source464ca042f9626e9634f90935f566061d1c5c75d6 has the same active protocol tree as the independently checked budget mergebfe2588. ProverSHA2560943d40856f2dbe6771b92b38e497d983a249435680ed6966decb7b8880520ac. Rust1.90.0, release opt-level3/thinLTO/4codegenunits. Hoste1bc9474d1d0,AMD EPYC-Genoa/x86_64KVM,8CPU quota,16GiB limit,affinity0..11. MAGNETAR_THREADS=8,RAYON_NUM_THREADS=8,TIMING=1,RSS=1. Exact argv, input hashes, source status and hardware are in [metadata](../../artifacts/root-j/release-profile/e20/meta.json).

Workloadguests/scale/bin/fibonacci-scale.e20.elf SHA256a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66; seedcdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2. [Trace work](../../artifacts/root-j/release-profile/trace-work.txt) establishes1048576virtual rows,732652active instructions and315924halted rows(69.8711%active). The independent Jolt tracer and native runner agree on732652retirements and output7f511615282440b6. The generated public instance agrees too. The prover's self-verification and a separate native verifier accept; modified-proof controls are recorded separately.

## Stage accounting and paper model

Every row below traces to [native events/samples](../../artifacts/root-j/release-profile/stages.json),[kernel totals](../../artifacts/root-j/release-profile/e20/final.json) and the source-bound work probe. Wall time uses top-level marker arrivals because the nested C3/Spartan timers have separate clocks: adding their printed deltas double counts or misattributes work. CPU uses20ms process samples with10ms kernel tick resolution. Sub-tick stages can report zero CPU. RSS is the largest observed stage sample, a lower bound rather than an exact continuous stage peak; only the kernel lifetime peak is exact. The sampled lifetime maximum exceeds the kernel counter by596KiB because proc counters have different asynchronous accounting. Thread counts show threads present, not simultaneous busy workers; CPU/wall is measured average utilization.

The paper publishes the protocol cost structure in§§4–5 and Table3 rates, not these per-stage CPU/RSS stopwatches. Its model cells below are source algorithm/geometry comparisons, not invented paper timings. Logical witness cells and nonzeros are work units, not instrumented field-multiplication totals; multiplication counts remain UNKNOWN.

|Stage|Elapsed seconds|Sampled CPU seconds|Observed RSS peak GiB|CPU/wall|Max threads present|Bound work units|Corresponding paper cost model|
|---|---:|---:|---:|---:|---:|---|---|
|guest_exec|0.158901|0.110000|0.114|0.692|9|732652 RV64I instructions; 315924 halted rows|Guest execution/trace construction; outside paper proving scope|
|build_vs|10.215157|10.200000|0.715|0.999|1|T x4096 logical witness bits; two sparse R1CS relations|Dual SIMD R1CS shares one witness; virtual segments discharged by consumers|
|prepare_pcs|27.963598|67.750000|6.530|2.423|17|59 components;7281311808 logical bits;2^33 packed bits;2^26 F128 slots|Mosaic packs committed direct/auxiliary segments; paper omits virtual segments|
|prove_vs|108.138707|631.620000|2.752|5.841|9|T=2^20;binary nnz7454/7336/811,field nnz68/3138/192|Virtual Spartan: two outer arguments and shared inner reduction|
|twist_regs|30.371757|38.500000|2.988|1.268|9|T=2^20 register accesses; address domain32|BinaryTwist; one-hot address components and read/write increments|
|twist_ram|49.755589|83.010000|3.109|1.668|9|T=2^20; RAM address-bit domain27|BinaryTwist for mutable data memory and increments|
|tape|89.827373|382.530000|4.597|4.259|17|T=2^20;32 input bytes;8 output bytes|Public I/O consistency; no separately published tape stopwatch row|
|scan|10.700974|19.100000|2.879|1.785|9|T=2^20; one-cell scan link|Memory consistency for the public I/O reduction; no separate paper row|
|state|2.021987|2.010000|2.751|0.994|9|T=2^20;entry/final and adjacent-state argument|Fetch-decode-execute consistency; current implementation adds explicit continuity|
|shift|9.078884|25.100000|2.802|2.765|17|T=2^20; all shift-route source dimensions|BinaryRouter shift/subword-store routing sumchecks|
|store|15.933171|15.910000|3.976|0.999|9|T=2^20; four store-width routes|BinaryRouter subword-store routing|
|shout|42.593981|177.400000|3.608|4.165|17|T=2^20;ROM address bits6|BinaryShout lookup and exact-one refinement; current gap still open|
|assemble|0.057826|0.060000|2.704|1.038|9|10 protocol sections plus exact-budget section|Batch all evaluation claims into one MosaicPCS evaluation argument|
|pcs|50.797156|126.340000|2.945|2.487|17|2^26 packed F128 slots;S149,rho1/8;dims[(20,6),(15,5)]|Ring switching and one Ligerito evaluation argument|
|rom_open|0.057527|0.040000|0.581|0.695|17|6 ROM address bits|Preprocessed ROM key opening|
|ram0_open|0.027942|0.020000|0.582|0.716|15|Initial memory image|Preprocessed initial RAM key opening|
|serialize|0.000099|0.000000|0.581|0.000|9|914816 proof bytes;11 section lengths|Canonical proof encoding|
|cli_tail_selfverify_io|0.194590|0.120492|0.582|0.619|9|One prover self-verification and file writes|Outside paper proving-time scope|

Sum elapsed447.895218seconds; sum CPU1579.820492seconds. Source [summary](../../artifacts/root-j/release-profile/summary.json) contains exact units and ratios. The selected proof-generation boundaries sum437.326571seconds after excluding guest/trace construction and CLI self-verification/I/O. build_vs mixes witness/relation preparation, so this scope split is explicit rather than a claimed exact replica of the paper's internal stopwatch.

Virtual Spartan108.139s,tape89.827s,PCS evaluation50.797s andRAM49.756s dominate; together they occupy66.65%of CLI wall. Early commitment preparation27.964s has the memory peak. The direct witness has4096columns and4294967296logical bits; Mosaic has59components,7281311808component bits and8589934592packed bits. Full virtual consumer discharge and active-field/one-hotness corrections remain required before redesign can promote.

## Paper comparison and inherited diagnosis

The [paper](https://eprint.iacr.org/2026/2423) Table3 Fibonacci row reports7.54millioncycles/s at2^20 and8.73million at2^22. Its experiments use12M4Max performance cores,128GiB,median of3afterwarmup,120bit parameters. Our one EPYC8CPU diagnostic produces2341.119nominal tracecycles/s includingCLIwork. The raw CLI/paper elapsed ratio is3220.7; hardware,security,scope,programcalibration and occupancy differ, so it is not a measured implementation speedup or slowdown. The target remains the published row; the commission's7.2Mprimarybar applies at2^22. Current2^22elapsed/CPU/RSS/proof/verifier values are UNKNOWN: no current release run at that scale has completed.

rc3(112c26573e242ca91f60ab1f885e1ca956c6faac) Cargo.toml independently confirms opt-level3,thinLTO,4codegenunits. The1.92x-per-doubling observation remains historical: one new scale point cannot remeasure growth. Disputec309bb08b9af still covers interpreting2^14to2^16(two doublings). The old roughly1000x diagnosis is attributed to its original measurement; current raw ratios above are separate and differently scoped. No historical referee ruling is invented.

Rerun exactcontrollerargv in metadata after the offline locked release build; retain final.json and verify the produced proof. Run benches/prover-profile/reconcile_j.py with--source464ca042f9626e9634f90935f566061d1c5c75d6 and--traceartifacts/root-j/release-profile/trace.json. Use the committed scripts/receipts rather than typing a verdict. The next gate remains required proof-security repairs and the frozen outside check; micro-kernels remain deferred.
