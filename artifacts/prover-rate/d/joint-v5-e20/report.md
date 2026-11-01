---
kind: evidence
---
# Frozen joint-v5 2^20 result

The exact joint-v5 proof completed and separately verified. CLI elapsed time was **473.069782s**, kernel CPU **2027.422527s**, lifetime kernel maxRSS **6,842,068KiB**, proof **1,189,212bytes**, and key **155bytes**. This is one diagnostic run, with0 established full-system security bits against target120; required claims and dispute c309bb08b9af remain OPEN. [Receipt](../../artifacts/prover-rate/d/joint-v5-e20/receipt.json.md), [native kernel data](../../artifacts/prover-rate/d/joint-v5-e20/e20/native/final.json.md).

Source62beb81228ceee4b4e23e453912b254a4f4640a5; production crates tree36f3fe2b8932ceaf181920702fc5c860c89d2282; protocol totalpcs-v5. Rust1.90.0/LLVM20.1.8, opt-level3, thin LTO, four codegen units, panic abort. Actual proverSHA2569d9bcf57a595efc83166a1f562c71f35fd779b86690453f673ef1612e5d53ca3; this differs from rootd76 and is not claimed to be that executable. Source/config/vendor hashes match the committed root joint source. [Freeze](../../artifacts/prover-rate/d/joint-v5-e20/freeze.json.md).

Fibonacci-scale E20, inputcdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2;1048576 trace rows,732652 genuine retirements and315924 halted rows, output7f511615282440b6. The seed and guest lineage match root jointE16; the scale ELF and146525 calibrated iterations differ appropriately. An independent scalar Fibonacci calculation agrees. Host49dfdd150094, AMD EPYC-Genoa,16 visible logical CPUs,8CPU cgroup quota,16GiB limit; eight requested Rayon/Magnetar workers. CPU quota is not a dedicated-core reservation. The actual host differs from rootE16 and inherited terminal-v4 measurements, so no matched-host speedup or normalized speedup is claimed. [Trace](../../artifacts/prover-rate/d/joint-v5-e20/preflight-trace.json.md), [native metadata](../../artifacts/prover-rate/d/joint-v5-e20/e20/native/meta.json.md).

|Stage|Arrival wall s|Sampled CPU s|CPU core_us/tracecycle|Ratio to paper WHOLEcycle budget|Sampled RSS KiB|CPU/wall|
|---|---:|---:|---:|---:|---:|---:|
|guest_exec|0.472988|0.100000|0.095367|0.059923|117,068|0.211|
|build_vs|9.921990|9.920000|9.460449|5.944316|746,640|1.000|
|prepare_pcs|27.431307|74.230000|70.791245|44.480499|6,842,516|2.706|
|prove_vs|82.133988|614.150000|585.699081|368.014256|2,881,444|7.477|
|twist_regs|40.327457|94.440000|90.065002|56.590843|3,421,552|2.342|
|twist_ram|60.188558|217.450000|207.376480|130.301555|3,433,492|3.613|
|tape|76.290147|412.590000|393.476486|247.234392|4,816,716|5.408|
|scan|17.762196|43.170000|41.170120|25.868559|3,298,840|2.430|
|state|3.454113|3.450000|3.290176|2.067327|2,914,600|0.999|
|shift|18.001319|71.220000|67.920685|42.676830|3,002,596|3.956|
|store|41.206215|41.210000|39.300919|24.694077|5,197,812|1.000|
|shout|57.737568|308.460000|294.170380|184.837055|4,805,932|5.342|
|assemble|0.197565|0.200000|0.190735|0.119845|4,327,352|1.012|
|pcs_total|37.735168|136.610000|130.281448|81.860177|3,117,188|3.620|
|serialize|0.089492|0.090000|0.085831|0.053930|1,405,272|1.006|
|cli_tail_selfverify_io|0.119710|0.132527|0.126388|0.079414|611,948|1.107|

Stage wall and CPU sums conserve the native lifetime. Root's unmodified explicit totalpcs-v5 reconciler is used. Boundaries are top-level marker arrivals, including pipe/scheduler delay; nested C3/Spartan/PCS printed clocks overlap and cannot be added. Process CPU includes all threads and is sampled at20ms with10ms kernel ticks; short intervals can have zero sampled CPU. Stage RSS is an asynchronous sample lower bound, with retained data included. Kernel wait4 supplies lifetime CPU/maxRSS. No build, selfcheck or field-count run overlapped this native interval. No warmup or median. [Stage accounting](../../artifacts/prover-rate/d/joint-v5-e20/e20/stages.json.md).

CPU_us_per_tracecycle=CPU_s*1000000/1048576. The requested paper budget12/7.54=1.59151193634 core_us is inferred WHOLE-proof capacity per trace cycle from Table3 Fibonacci2^20 on12 M4 Max performance cores, not measured paper CPU or per-stage allocations. Hardware, field/security regime, occupancy, workload and stopwatch differ. This CLI includes execution, trace building and self-verification; paper proving time excludes trace construction. Paper per-stage CPU and corresponding field counts remain UNKNOWN. [Core costs](../../artifacts/prover-rate/d/joint-v5-e20/core-costs.json.md), [paper](https://eprint.iacr.org/2026/2423.pdf#page=37).

VS maps to dual SIMD R1CS/Virtual Spartan (§§4.3,5.1,5.3); registers/RAM/scan to BinaryTwist and exact-one work (§4.4), with complete RAM ABI32/proof30 semantics still separately owned; tape to explicit I/O consistency; shift/store to BinaryRouter (§5.4); Shout to authenticated bytecode lookup (§4.4); prepare_pcs/pcs_total to packed disjoint subcubes, ring switching and one joint terminal argument (§5.2). The full proof has59 G components, G_log_bits33, packed G_log_F12826, joint_rounds21 and terminal schedule[[16, 6], [12, 4]]; source-top query counts[149, 8, 8]. [Exact geometry](../../artifacts/prover-rate/d/joint-v5-e20/geometry.json.md), [conserved bytes](../../artifacts/prover-rate/d/joint-v5-e20/proof-anatomy.json.md).

Before launch, the fresh locked offline release build, full unguarded selfcheck14PASS/0FAIL/0SKIP, current-binding controls and small native gates passed. The historical guard125 is not a passing check and is retained as history. After this exact profile, separate honest verification accepts and modified proof, output, input, requested cycles, another program's key, each G/ROM/RAM0 source opening and the shared terminal oracle reject. Source/terminal controls preserve codec shape and proof byte length. These are verification controls, not a complete soundness proof. [Gates](../../artifacts/prover-rate/d/joint-v5-e20/selfcheck.log.md), [rejection logs](../../artifacts/prover-rate/d/joint-v5-e20/e20/shared-terminal.log.md).

No field count from e928 or another cohort is substituted for this E20 run. The separate e928 exact-source16-stage adapter remains an earlier measurement; machine instruction retirement and current E20 multiplication counts are UNKNOWN. No arithmetic/kernel change was made for profiling. Root retains C3/field/hash/transcript/codec integration and extraction review. The separate packed-VS baseline/candidate count comparison ran only after this clean profile completed; its seed/transcript and stage-only scope differ.
