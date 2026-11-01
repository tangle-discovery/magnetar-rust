---
kind: evidence
---
# Field work and quick release profile

Prioritize the sparse representation work in VS. At 2^16 rows, VS invokes F256 multiplication 850,632,030 times; 796,576,499 calls have a zero operand. Tape makes 266,658,711 calls, including 107,079,697 with a unit operand. Both operand classes enter the generic multiply body in the current field source. These are construction and representation findings, with no kernel change or predicted speedup. [Measured counts](../../artifacts/prover-rate/d/field-accounting/count-complete/assessment.json.md), [source overlay](../../artifacts/prover-rate/d/field-accounting/overlay-complete.json.md), [stage data](../../artifacts/prover-rate/d/field-accounting/stage-counts.csv.md).

The separate clean release run took 40.310420 s elapsed and 130.666582 s CPU, peaked at 1,591,776 KiB kernel RSS, and produced 957,404 proof bytes with a 155-byte key. Its exact proof verifies and rejects changed proof bytes, public output and requested cycles. All three count/timing proofs have the same SHA256. This remains a research diagnostic: full-system security established 0 bits, target 120; inherited required claims and dispute c309bb08b9af remain OPEN. [Release receipt](../../artifacts/prover-rate/d/field-accounting/release/receipt.json.md), [assessment](../../artifacts/prover-rate/d/field-accounting/release/assessment.json.md), [current-binding controls](../../artifacts/prover-rate/d/field-accounting/current-binding/receipt.json.md).

Source: current root restricted ref sandbox-4eba4ad280cd, frozen at e928eeb78f175168a0f96ca89fbf824ccdee9c03, crates tree 36f3fe2b8932ceaf181920702fc5c860c89d2282. This source contains joint PCS and emits pcs_total. Relative to repaired production442edfa, changes are confined to the joint PCS evaluator, PCS assembly, C3 and preprocessing; the full production diff is retained. The resumed s0:s3 author is materialized on branch sandbox-cebb62e1d5cb, host49dfdd150094, distinct from predecessor hosta7dfd162253e. Provider actor/materialization receipt is unavailable in this tool set. No matched-host gain is claimed. [Identity](../../artifacts/prover-rate/d/field-accounting/identity.json.md), [freeze](../../artifacts/prover-rate/d/field-accounting/freeze.json.md), [production diff](../../artifacts/prover-rate/d/field-accounting/source-diff-from-repaired.patch.md).

## Exact current 2^16 run

The Fibonacci scale ELF and seed are archived. Requested cycles and trace rows are 65,536; it retires 46,057 instructions and has 19,479 halted rows. Seed cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 produces output7debf26cd8c94bff. This is the scale guest, distinct from the short commission Fibonacci ABI and the paper's operation calibration. [Trace](../../artifacts/prover-rate/d/field-accounting/trace.json.md), [work geometry](../../artifacts/prover-rate/d/field-accounting/trace-work.txt.md).

Rust1.90.0, LLVM20.1.8; release opt-level3, thin LTO, four codegen units, panic abort. Prover SHA256 bf7500dcba011ee5c4a29f76f0ed6f7822695eeac030ea064dabfe76ca07a6a7. Host AMD EPYC-Genoa, x86_64 KVM, 16 visible logical CPUs and affinity0–15; cgroup8-CPU quota and16GiB memory limit; MAGNETAR_THREADS=8 and RAYON_NUM_THREADS=8. Quota is shared capacity, not dedicated cores. Clean and count builds use separate detached checkouts/target directories. Frozen executable copies were never rebuilt. No selfcheck, build or count ran during the native release interval. One run, no warmup or median. [Metadata](../../artifacts/prover-rate/d/field-accounting/release/native/meta.json.md), [kernel receipt](../../artifacts/prover-rate/d/field-accounting/release/native/final.json.md), [nonoverlap evidence](../../artifacts/prover-rate/d/field-accounting/nonoverlap.json.md).

Columns combine separately measured counts and release times for identical source/ELF/seed/request. Instrumented wall times are not release performance. CPU uses process-wide sampled counter deltas, including all threads; stage RSS is an asynchronous sample lower bound. Top-level intervals are successive marker-arrival windows. Nested Spartan/C3/PCS clocks overlap and must not be summed. Short intervals can have zero sampled CPU. Kernel wait4 supplies lifetime CPU/maxRSS. Pipe/scheduler delay and the external sampler affect boundaries; sampler CPU is excluded from child CPU. [Stage ruler](../../artifacts/prover-rate/d/field-accounting/quick_e16_assess.py.md), [raw events](../../artifacts/prover-rate/d/field-accounting/release/native/events.jsonl.md).

|Stage|F256 calls|F256 zero operand|F256 unit operand|Inclusive K calls|Inclusive base backend products|Release wall s|Release CPU s|
|---|---:|---:|---:|---:|---:|---:|---:|
|guest_exec|0|0|0|0|0|0.092660|0.030000|
|build_vs|0|0|0|0|0|0.647056|0.650000|
|prepare_pcs|0|0|0|21,530|264,266,842|1.920884|3.850000|
|prove_vs|850,632,030|796,576,499|13,332,306|3,006,118,127|3,006,118,127|6.644505|38.420000|
|twist_regs|151,782,134|39,407,185|31,248,279|455,421,930|455,421,930|3.175763|5.750000|
|twist_ram|423,676,550|133,646,297|32,460,615|1,271,079,696|1,271,079,696|5.041076|13.970000|
|tape|266,658,711|4,316,889|107,079,697|799,996,221|799,996,221|3.912984|16.280000|
|scan|51,074,932|29,509,949|6,833,118|153,238,106|153,238,106|1.242359|3.320000|
|state|3,081,078|2,129,120|354,666|9,244,690|9,244,690|0.217399|0.210000|
|shift|160,590,498|115,934,572|27,298,748|481,774,611|481,774,611|1.347937|4.870000|
|store|85,410,898|75,749,374|4,182,317|256,238,706|256,238,706|3.192455|3.190000|
|shout|122,743,256|20,811,514|59,539,861|368,233,506|368,233,506|4.155998|20.020000|
|assemble|0|0|0|0|0|0.009983|0.000000|
|pcs_total|349,187,389|235,454,124|7,705,397|1,058,466,444|1,070,787,276|8.674185|20.060000|
|serialize|0|0|0|0|0|0.004327|0.000000|
|cli_tail_selfverify_io|329,421|47,848|14,214|1,033,006|1,033,006|0.030850|0.046582|

The unit class excludes zero operands. Mixed and sparse operands remain included: both embedded K, exactly one embedded K, and both extension operands form the remaining mutually exclusive F256 classes in the CSV. An operand shape records actual values, not an optimization. Existing call-site bypasses never reach F256::mul and are not fabricated as calls. No per-stage sample is a hardware-utilization guarantee. [Full schema and whole totals](../../artifacts/prover-rate/d/field-accounting/summary.json.md).

## Inclusive lowering and controls

Dynamic measured totals are 2,465,166,897 F256::mul calls and 7,860,866,573 K::mul calls. The latter already contains 7,395,500,691 calls inside F256 multiplication. Do not add these totals together. Backend invocation counts include batched FFT kernels and the first-use square table initializer that bypass K::mul: 8,137,428,621 x86 PCLMUL base products plus 4,096 portable products; PMULL0. The separate marith reference multiplier is instrumented and measured0 on this workload. [Counters](../../artifacts/prover-rate/d/field-accounting/counter-complete.rs.md), [complete coverage control](../../artifacts/prover-rate/d/field-accounting/count-coverage-comparison.json.md).

Exact source model: each F256 product uses three K multiplications and one mul_pow_x(121) shift/fold. It has no zero/unit fastpath. F256 square uses two base squares plus one generic MU multiplication; norm and inversion invoke additional K products. Base square uses a byte lookup table; building that table executes4,096 portable products, included above. K::mul has no zero/unit fastpath. The x86 backend performs four 64-bit carryless products and three carryless reduction products, seven intrinsic operations per base backend body. Thus7×the measured PCLMUL backend count is a source-model count, not measured machine instruction retirement: compiler folding and instruction execution remain UNKNOWN. Portable multiplication uses four clmul64 bodies plus shift/XOR reduction; its bit-loop work depends on operands. PMULL lowering is four 64-bit products plus shift reduction, with no measured PMULL products here. Nothing assumes a universal3×base cost or duplicates totals.

Specialized products remain separate: 131,774,068 K::mul_x and 2,465,166,897 K::mul_pow_x calls, 465,250 K::square calls and 65,131,038 F256::mul_small calls. Here every mul_small operand is in2..7 and follows shift/add lowering. Zero/unit branches in mul_small are counted separately when reached. FFT zero twiddles skipped1,920 generic products; unit tails used71,303,168 add-only operations. Batch zero-scalar bypasses are included by explicit skipped-element counters. These operation classes are not silently added to generic products. [Hand-count controls](../../artifacts/prover-rate/d/field-accounting/count-controls-complete-assessed.json.md), [reference multiplier controls](../../artifacts/prover-rate/d/field-accounting/arith-control-assessed.json.md).

Registry snapshots include every arithmetic thread, including terminated scoped workers and the live Rayon pool; 5,917 distinct arithmetic threads registered across the process, with at most17 concurrent threads observed. This count is not the worker quota. Each counter is a per-thread checked u64; totals sum in u128. Known-count controls include32 terminated workers, scalar/mixed/zero/unit cases, FFT bypasses and backend products outside K::mul. Seven degraded counter receipts reject. The explicit overflow control marks overflow and rejects a complete-count claim. Every metric conserves per-thread→snapshot→stage→whole totals; source lowering independently checks exactly3 K calls per F256 call. [Counter controls](../../artifacts/prover-rate/d/field-accounting/count-controls-complete-assessed.json.md), [overflow](../../artifacts/prover-rate/d/field-accounting/overflow-control-assessed.json.md), [complete raw count archive](../../artifacts/prover-rate/d/field-accounting/encoded/manifest.json.md).

Standard SHA-256/SHA-3 transcript and Merkle operations execute within these stage windows and their CPU is included. Their integer/bitwise operations are outside a field-multiplication count; a transcript challenge itself creates no field product. Any subsequent field arithmetic is included at its field entry/backend. Hash invocations, byte work and paper corresponding field-operation counts remain UNKNOWN.

## Inherited 2^20 CPU cost units

The completed repaired receipt is reused; it was not rerun. Source3b2c9373b4f8b1913701ceb8daf52e09195400cd, production442edfa, profile7094e71f and independent lead33a54907 bind521.621352779s elapsed,2074.361523CPU seconds,1,048,576 trace rows and732,652 retirements. Root calls the same receipt profile45ba178; this is a root reference, not a local Git commit. [Inherited stages](../../artifacts/prover-rate/d/field-accounting/inherited/e20/stages.json.md), [root supplied CPU units](../../artifacts/prover-rate/d/field-accounting/inherited/lead-cpu-budget-2e20.json.md).

CPU_us_per_tracecycle = CPU_s ×1,000,000 /1,048,576. The requested paper capacity budget is12 /7.54 =1.59151193634 core_microseconds per WHOLE trace cycle, from Table3 Fibonacci2^20 at7.54M cycles/s on12 M4 Max performance cores. Each ratio below divides one measured stage by that WHOLE-cycle capacity budget. These are neither paper per-stage budgets nor measured paper CPU. They are conditional comparisons across different hardware, workloads, occupancy, security and timing scope. Paper proof-generation excludes trace construction; this CLI includes it and self-verification. Paper uses120-bit configuration and median after warmup; this implementation has0 established full-system bits. The paper's per-stage CPU and multiplication counts are UNKNOWN. [Recomputed CPU units](../../artifacts/prover-rate/d/field-accounting/cpu-budget-2e20.json.md), [paper §6.1 and Table3](https://eprint.iacr.org/2026/2423.pdf#page=37).

|Inherited stage|CPU s|CPU_us_per_tracecycle|Ratio to paper WHOLEcycle budget|
|---|---:|---:|---:|
|guest_exec|0.110000|0.104904|0.065915|
|build_vs|10.590000|10.099411|6.345797|
|prepare_pcs|69.380000|66.165924|41.574256|
|prove_vs|654.620000|624.294281|392.264907|
|twist_regs|97.230000|92.725754|58.262682|
|twist_ram|217.980000|207.881927|130.619144|
|tape|416.350000|397.062302|249.487480|
|scan|39.400000|37.574768|23.609479|
|state|3.880000|3.700256|2.324994|
|shift|72.770000|69.398880|43.605630|
|store|43.020000|41.027069|25.778675|
|shout|315.040000|300.445557|188.779958|
|assemble|0.080000|0.076294|0.047938|
|pcs|133.730000|127.534866|80.134408|
|rom_open|0.040000|0.038147|0.023969|
|ram0_open|0.020000|0.019073|0.011985|
|serialize|0.000000|0.000000|0.000000|
|cli_tail_selfverify_io|0.121523|0.115893|0.072820|

Whole-process CPU cost is1978.265307 core_us per trace row, 1243.010035×the conditional capacity budget. Per-stage CPU conserves the kernel total. No field-count scaling from2^16 to2^20 is claimed; the available dynamic counts belong only to the current2^16 source/workload.

## Source and paper mapping

VS: C3 prove_vs→mspartan/virtual.rs dual SIMD reduction, sparse_outer.rs and simd.rs; paper §§4.3,5.1,5.3 uses shared-witness binary/packed relations and virtual segment discharge. Tape: C3 prove_tape→memstages.rs→F256 memory/sumcheck adapter; input/output consistency has no separate paper stopwatch. Registers/RAM/scan: BinaryTwist and exact-one address work (§4.4), with source address dimensions recorded without asserting complete ABI32/proof30 semantics. Shift/store: BinaryRouter routing (§5.4). Shout: public bytecode lookup/exact-one (§4.4). prepare_pcs/pcs_total: disjoint packed subcubes, ring switching and the joint Ligerito argument (§5.2), rather than the predecessor's three separate top-level opening markers. [Frozen source hashes](../../artifacts/prover-rate/d/field-accounting/freeze.json.md), [geometry](../../artifacts/prover-rate/d/field-accounting/trace-work.txt.md).

These counts support the existing VS and tape owners. Root retains C3, evalarg, codec, parameters, VK and shared field/hash/transcript integration. Macro construction repairs proceed now; primitive tuning waits on required premises.

## Checks, failures and next use

The exact locked offline release build passed. Fresh current-binding controls passed an honest proof, rejected an invalid relation and a current-prefix modified reduction polynomial. Unmodified selfcheck passed its early build/native/rejection/2^14 scaling checks, then exited125 at the explicit e20 authorization guard. Full selfcheck is UNKNOWN here; root owns that launch. Existing native-j/reconciler files are unchanged; all19 degraded controls and the native full/nonzero/print-only collector controls pass. The e16 ruler also refuses seven degraded receipts. The complete count binary has the same production source and arithmetic, with feature-gated hooks and one optional diagnostic dependency; the clean production Cargo.lock is unchanged. [Check logs](../../artifacts/prover-rate/d/field-accounting/selfcheck.log.md), [guard](../../artifacts/prover-rate/d/field-accounting/selfcheck-e20-guard.sh.md), [original calibration](../../artifacts/prover-rate/d/field-accounting/native-j-calibration.json.md), [native controls](../../artifacts/prover-rate/d/field-accounting/native-collector-controls-eligible/receipt.json.md).

Failed first build (toolchain absent), unset Git identity, unavailable profile45ba178 commit lookup, two collector working-directory/output-directory failures and the corrected source probe paths are retained with commands/output. The initial36-metric count was rerun only to include marith's independent reference site; all common totals and proof bytes match. Required soundness claims and c309bb08b9af remain open. The first partial Knowledge write is confirmed by a later read with its exact page digest. Final evidence proposals and raw receipts are retained in restricted Git until delivery confirms. Rendering is UNKNOWN because Chromium is unavailable; no cold-reader pass is claimed. [Failure ledger](../../artifacts/prover-rate/d/field-accounting/first-failures.log.md), [publication state](../../artifacts/prover-rate/d/field-accounting/publication-state.json.md).

Next: root/VS owner can use the sparse zero-operand concentration to choose a representation experiment; tape owner can inspect unit/mixed-factor work. Preserve honest, statement, reduction and residual-authentication rejection controls on any construction patch. Independently remeasure only after a concrete candidate, on frozen source and matched physical host/workload/security. Root owns full2^20 profiling. The field counter overlay is a scoped diagnostic proposal for the shared-field owner, not an integrated production change.
