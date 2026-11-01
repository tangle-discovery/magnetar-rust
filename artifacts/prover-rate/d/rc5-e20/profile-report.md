---
kind: evidence
---
# Exact RC5 prover profile at 2^20

Continue construction repairs in Virtual Spartan, table lookup and RAM consistency. Those stages consume most of the measured CPU work. Full-system security remains unestablished, so this diagnostic supports source repair decisions while the required claim gates remain open.

The exact shipped release completed in **400.283194 s wall** and **1580.526419 CPU s**, with **6,842,724 KiB** lifetime kernel peak RSS. Fresh honest verification and all nine rejection controls passed. The proof is **1,189,212 bytes**, and its key is **155 bytes**. [Native and control receipt](receipt.json.md)

The trace has 1,048,576 rows: 732,652 retired RV64I instructions and 315,924 halted rows. The independently computed Fibonacci output is `7f511615282440b6`, after 146,525 calibrated iterations. [Trace/work](run/trace-work.txt.md)

## Measured stages

Wall windows use top-level marker arrival. CPU deltas use process samples; RSS values are sampled observations. Nested Spartan, C3 and PCS printed clocks overlap and cannot be added. Whole-process CPU/RSS comes from `wait4`. [Raw accounting](run/stages.json.md)

|Stage|Wall s|CPU s|CPU/wall|Sampled peak MiB|Core µs/row|Relative to paper whole-row budget|
|---|---:|---:|---:|---:|---:|---:|
|guest_exec|[0.231](run/stages.json.md)|[0.110](run/stages.json.md)|[0.48](run/stages.json.md)|[146.8](run/stages.json.md)|[0.105](../rc5-e20-counts/core-costs-with-counts.json.md)|[0.1](../rc5-e20-counts/core-costs-with-counts.json.md)|
|build_vs|[11.103](run/stages.json.md)|[11.100](run/stages.json.md)|[1.00](run/stages.json.md)|[728.5](run/stages.json.md)|[10.586](../rc5-e20-counts/core-costs-with-counts.json.md)|[6.7](../rc5-e20-counts/core-costs-with-counts.json.md)|
|prepare_pcs|[28.749](run/stages.json.md)|[81.560](run/stages.json.md)|[2.84](run/stages.json.md)|[6682.7](run/stages.json.md)|[77.782](../rc5-e20-counts/core-costs-with-counts.json.md)|[48.9](../rc5-e20-counts/core-costs-with-counts.json.md)|
|prove_vs|[74.585](run/stages.json.md)|[545.650](run/stages.json.md)|[7.32](run/stages.json.md)|[2783.0](run/stages.json.md)|[520.372](../rc5-e20-counts/core-costs-with-counts.json.md)|[327.0](../rc5-e20-counts/core-costs-with-counts.json.md)|
|twist_regs|[41.141](run/stages.json.md)|[95.310](run/stages.json.md)|[2.32](run/stages.json.md)|[3341.4](run/stages.json.md)|[90.895](../rc5-e20-counts/core-costs-with-counts.json.md)|[57.1](../rc5-e20-counts/core-costs-with-counts.json.md)|
|twist_ram|[61.069](run/stages.json.md)|[222.610](run/stages.json.md)|[3.65](run/stages.json.md)|[3356.6](run/stages.json.md)|[212.297](../rc5-e20-counts/core-costs-with-counts.json.md)|[133.4](../rc5-e20-counts/core-costs-with-counts.json.md)|
|tape|[5.274](run/stages.json.md)|[5.310](run/stages.json.md)|[1.01](run/stages.json.md)|[2748.3](run/stages.json.md)|[5.064](../rc5-e20-counts/core-costs-with-counts.json.md)|[3.2](../rc5-e20-counts/core-costs-with-counts.json.md)|
|scan|[17.182](run/stages.json.md)|[43.150](run/stages.json.md)|[2.51](run/stages.json.md)|[3253.0](run/stages.json.md)|[41.151](../rc5-e20-counts/core-costs-with-counts.json.md)|[25.9](../rc5-e20-counts/core-costs-with-counts.json.md)|
|state|[3.505](run/stages.json.md)|[3.510](run/stages.json.md)|[1.00](run/stages.json.md)|[2845.7](run/stages.json.md)|[3.347](../rc5-e20-counts/core-costs-with-counts.json.md)|[2.1](../rc5-e20-counts/core-costs-with-counts.json.md)|
|shift|[18.420](run/stages.json.md)|[74.340](run/stages.json.md)|[4.04](run/stages.json.md)|[2939.2](run/stages.json.md)|[70.896](../rc5-e20-counts/core-costs-with-counts.json.md)|[44.5](../rc5-e20-counts/core-costs-with-counts.json.md)|
|store|[42.932](run/stages.json.md)|[42.930](run/stages.json.md)|[1.00](run/stages.json.md)|[5075.6](run/stages.json.md)|[40.941](../rc5-e20-counts/core-costs-with-counts.json.md)|[25.7](../rc5-e20-counts/core-costs-with-counts.json.md)|
|shout|[56.004](run/stages.json.md)|[313.080](run/stages.json.md)|[5.59](run/stages.json.md)|[4189.9](run/stages.json.md)|[298.576](../rc5-e20-counts/core-costs-with-counts.json.md)|[187.6](../rc5-e20-counts/core-costs-with-counts.json.md)|
|assemble|[0.039](run/stages.json.md)|[0.030](run/stages.json.md)|[0.76](run/stages.json.md)|[2765.8](run/stages.json.md)|[0.029](../rc5-e20-counts/core-costs-with-counts.json.md)|[0.0](../rc5-e20-counts/core-costs-with-counts.json.md)|
|pcs_total|[39.937](run/stages.json.md)|[141.710](run/stages.json.md)|[3.55](run/stages.json.md)|[3039.3](run/stages.json.md)|[135.145](../rc5-e20-counts/core-costs-with-counts.json.md)|[84.9](../rc5-e20-counts/core-costs-with-counts.json.md)|
|serialize|[0.012](run/stages.json.md)|[0.020](run/stages.json.md)|[1.64](run/stages.json.md)|[598.1](run/stages.json.md)|[0.019](../rc5-e20-counts/core-costs-with-counts.json.md)|[0.0](../rc5-e20-counts/core-costs-with-counts.json.md)|
|cli_tail_selfverify_io|[0.099](run/stages.json.md)|[0.106](run/stages.json.md)|[1.07](run/stages.json.md)|[598.0](run/stages.json.md)|[0.101](../rc5-e20-counts/core-costs-with-counts.json.md)|[0.1](../rc5-e20-counts/core-costs-with-counts.json.md)|

All stages together cost **1507.307 core µs/trace row**. The paper Fibonacci rate at 2^20 is 7.54 million cycles/s on 12 M4 Max performance cores. Dividing 12 by 7.54 gives an inferred whole-proof budget of **1.591512 core µs/cycle**. Each ratio above prices this implementation stage against that entire paper budget. Actual paper CPU utilization, corresponding stage times, stage RSS and arithmetic counts are UNKNOWN.

[Paper Table3](https://eprint.iacr.org/2026/2423.pdf#page=37); [experimental scope §6.1](https://eprint.iacr.org/2026/2423.pdf#page=35). The mounted revised 2026-10-15 text has SHA256 `96825dd7fd017cdd318bc16cf2d162020ab4cee288f03e9ed7a859c1b369be07`. The paper reports a median of three runs after warm-up, at 120-bit configuration, with proof generation separated from guest execution/trace construction. This is one CLI-inclusive diagnostic on another host with partial active occupancy and open security premises. These cost ratios establish no normalized speedup or paper-rate achievement. Current 2^22 performance is UNKNOWN.

## Work and paper construction

|Stage|Measured or source-bound work|Corresponding construction|
|---|---|---|
|guest_exec|[732,652 retired instructions; 315,924 halted rows](run/trace-work.txt.md)|§6.1 execution/trace belongs to end-to-end scope|
|build_vs|[4,096 shared witness columns; T=1,048,576](run/trace-work.txt.md)|§5.1 two SIMD R1CS relations on one witness|
|prepare_pcs|[59 components; 2^33 packed bits / 2^26 F128 slots](run/trace-work.txt.md)|§5.2 Mosaic subcubes and early commitment|
|prove_vs|[binary matrix nnz 7454/7336/811; field 68/3138/192](run/trace-work.txt.md)|§5.3 shared outer reductions and segment claims|
|twist_regs|[T rows; 32 registers; two reads/one write](run/trace-work.txt.md)|§4.4 BinaryTwist address and access consistency|
|twist_ram|[T rows; one read/one write; 27 address bits](run/trace-work.txt.md)|§4.4 mutable-memory BinaryTwist|
|tape|[T rows; input 32/output 8 bytes; contracted implementation](run/trace-work.txt.md)|public I/O consistency; separate paper cost UNKNOWN|
|scan|[T rows; one-cell scan link](run/trace-work.txt.md)|I/O memory consistency; separate paper cost UNKNOWN|
|state|[T rows; boundary and adjacent-state checks](run/trace-work.txt.md)|§5.1 / Remark4 adjacent-state extension|
|shift|[T rows; fixed word/selector geometry](run/trace-work.txt.md)|§5.4 BinaryRouter shift reduction|
|store|[T rows; four implemented store-width routes](run/trace-work.txt.md)|§5.4 BinaryRouter subword stores|
|shout|[T rows; ROM address dimension 6](run/trace-work.txt.md)|§4.4 BinaryShout table/one-hot consistency|
|assemble|[ten protocol sections plus exact request](receipt.json.md)|§5.2 lifting, batching and ring-switching seams|
|pcs_total|[G/ROM/RAM0 packed logs 26/7/6; one joint argument](receipt.json.md)|§5.2 one total evaluation; terminal [(16,6),(12,4)]|
|serialize|[1,189,212 proof bytes; Mosaic 850,032 bytes](receipt.json.md)|canonical wire encoding|
|cli_tail_selfverify_io|[remaining framing, self-verification and file I/O](run/trace-work.txt.md)|CLI scope beyond internal proof stopwatch|

Work geometry is read from the exact trace probe. Field-operation totals come only from the separate instrumentation below.

## Separate arithmetic counts

The instrumented E20 proof is byte-identical to the release proof and passes the shipped verifier. Every counter conserves from registered threads through cumulative snapshots, stage deltas and the whole run. Counts include nested work; the columns below must be compared separately. [Full count schema](../rc5-e20-counts/counts-core-schema.json.md)

|Stage|F256 multiply calls|Inclusive K128 calls|K128 calls nested in F256|Generic base backend products|Nonzero, nonunit backend products|
|---|---:|---:|---:|---:|---:|
|guest_exec|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|
|build_vs|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|
|prepare_pcs|[0](../rc5-e20-counts/counts-core-schema.json.md)|[23,898](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[5,301,628,314](../rc5-e20-counts/counts-core-schema.json.md)|[4,789,082,732](../rc5-e20-counts/counts-core-schema.json.md)|
|prove_vs|[13,598,629,724](../rc5-e20-counts/counts-core-schema.json.md)|[41,284,908,883](../rc5-e20-counts/counts-core-schema.json.md)|[40,795,889,172](../rc5-e20-counts/counts-core-schema.json.md)|[41,284,908,883](../rc5-e20-counts/counts-core-schema.json.md)|[2,177,466,465](../rc5-e20-counts/counts-core-schema.json.md)|
|twist_regs|[2,464,157,658](../rc5-e20-counts/counts-core-schema.json.md)|[7,392,556,638](../rc5-e20-counts/counts-core-schema.json.md)|[7,392,472,974](../rc5-e20-counts/counts-core-schema.json.md)|[7,392,556,638](../rc5-e20-counts/counts-core-schema.json.md)|[3,737,429,194](../rc5-e20-counts/counts-core-schema.json.md)|
|twist_ram|[6,803,219,990](../rc5-e20-counts/counts-core-schema.json.md)|[20,409,717,816](../rc5-e20-counts/counts-core-schema.json.md)|[20,409,659,970](../rc5-e20-counts/counts-core-schema.json.md)|[20,409,717,816](../rc5-e20-counts/counts-core-schema.json.md)|[12,304,044,298](../rc5-e20-counts/counts-core-schema.json.md)|
|tape|[12,025,080](../rc5-e20-counts/counts-core-schema.json.md)|[36,082,808](../rc5-e20-counts/counts-core-schema.json.md)|[36,075,240](../rc5-e20-counts/counts-core-schema.json.md)|[36,082,808](../rc5-e20-counts/counts-core-schema.json.md)|[31,760,573](../rc5-e20-counts/counts-core-schema.json.md)|
|scan|[842,233,984](../rc5-e20-counts/counts-core-schema.json.md)|[2,526,718,478](../rc5-e20-counts/counts-core-schema.json.md)|[2,526,701,952](../rc5-e20-counts/counts-core-schema.json.md)|[2,526,718,478](../rc5-e20-counts/counts-core-schema.json.md)|[717,721,470](../rc5-e20-counts/counts-core-schema.json.md)|
|state|[49,284,166](../rc5-e20-counts/counts-core-schema.json.md)|[147,854,318](../rc5-e20-counts/counts-core-schema.json.md)|[147,852,498](../rc5-e20-counts/counts-core-schema.json.md)|[147,854,318](../rc5-e20-counts/counts-core-schema.json.md)|[28,249,231](../rc5-e20-counts/counts-core-schema.json.md)|
|shift|[2,521,659,098](../rc5-e20-counts/counts-core-schema.json.md)|[7,564,980,891](../rc5-e20-counts/counts-core-schema.json.md)|[7,564,977,294](../rc5-e20-counts/counts-core-schema.json.md)|[7,564,980,891](../rc5-e20-counts/counts-core-schema.json.md)|[704,135,244](../rc5-e20-counts/counts-core-schema.json.md)|
|store|[1,362,382,038](../rc5-e20-counts/counts-core-schema.json.md)|[4,087,153,458](../rc5-e20-counts/counts-core-schema.json.md)|[4,087,146,114](../rc5-e20-counts/counts-core-schema.json.md)|[4,087,153,458](../rc5-e20-counts/counts-core-schema.json.md)|[227,115,777](../rc5-e20-counts/counts-core-schema.json.md)|
|shout|[1,837,487,396](../rc5-e20-counts/counts-core-schema.json.md)|[5,512,466,634](../rc5-e20-counts/counts-core-schema.json.md)|[5,512,462,188](../rc5-e20-counts/counts-core-schema.json.md)|[5,512,466,634](../rc5-e20-counts/counts-core-schema.json.md)|[1,912,111,986](../rc5-e20-counts/counts-core-schema.json.md)|
|assemble|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|
|pcs_total|[1,115,819,850](../rc5-e20-counts/counts-core-schema.json.md)|[3,522,468,938](../rc5-e20-counts/counts-core-schema.json.md)|[3,347,459,550](../rc5-e20-counts/counts-core-schema.json.md)|[5,225,682,794](../rc5-e20-counts/counts-core-schema.json.md)|[3,354,902,937](../rc5-e20-counts/counts-core-schema.json.md)|
|serialize|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|[0](../rc5-e20-counts/counts-core-schema.json.md)|
|cli_tail_selfverify_io|[347,985](../rc5-e20-counts/counts-core-schema.json.md)|[1,091,814](../rc5-e20-counts/counts-core-schema.json.md)|[1,043,955](../rc5-e20-counts/counts-core-schema.json.md)|[1,091,814](../rc5-e20-counts/counts-core-schema.json.md)|[833,058](../rc5-e20-counts/counts-core-schema.json.md)|
|Whole|[30,607,246,969](../rc5-e20-counts/counts-core-schema.json.md)|[92,486,024,574](../rc5-e20-counts/counts-core-schema.json.md)|[91,821,740,907](../rc5-e20-counts/counts-core-schema.json.md)|[99,490,842,846](../rc5-e20-counts/counts-core-schema.json.md)|[29,984,852,965](../rc5-e20-counts/counts-core-schema.json.md)|

F256 denotes GF(2^256); K128 is the base field GF(2^128). Each F256 multiply contains three base-field multiply calls. These are dynamically measured source-path calls, including zero/unit operand classes and specialized bypass counters in the full schema. Hardware instruction retirement and corresponding paper arithmetic counts remain UNKNOWN. Count compiler Rust 1.99.1 differs from shipped release Rust 1.90.0; instrumented elapsed/CPU values remain separate from release timing.

## Identity and limits

Sandbox `sandbox-6764ea227773`, native host `4d53945eae4f`; CPU AMD EPYC-Genoa Processor; affinity 16 logical CPUs; quota 8 CPUs; memory cap 16 GiB. `MAGNETAR_THREADS=8` and `RAYON_NUM_THREADS=8`; up to 17 native threads were observed. Average lifetime CPU/wall was 3.948521. The sampled RSS maximum exceeds the kernel peak by 396 KiB; asynchronous proc observations remain a separate ruler.

Source `2b2a908759c1c9e8cad31d8b4a48e024160504ca`, crates tree `84fd04587be3cdffd1c8ca884e6eb4bf879865ba`, production-equivalent to immutable RC5 `b8dc4a934c62acc9bc0d963743b202cfc35027ef`. Prover SHA256 `13fcf3a19f981d22c12f3964d948ef0624b8e513be8dbc4feb755fecae855e12`. All binaries came unchanged from the transported root archive. The source helper checked 1,082 source/workload files. [Freeze](bundle/freeze.json.md)

The release compiler receipt is Rust 1.90.0, commit `1159e78c4747b02ef996e55082b704c09b970588`, LLVM 20.1.8, x86_64-unknown-linux-gnu. A compiler executable digest and original build environment flags were not transported and remain UNKNOWN. The transported executable digests are exact.

Root receipts on this exact source/executable retain workspace 588 pass/0 fail/2 ignored, locked release, selfcheck 14, current binding and FIPS 34. They are root gates, not locally rebuilt gates. Fresh controls invoke the shipped verifier with only key/proof/public and cycles; working-directory isolation is not an OS read-denial jail.

The historical joint-only source 62beb812 result remains 473.069782 s wall/2027.422527 CPU s/6842068 KiB/1189212 proof bytes/155 key bytes. This current proof has identical bytes. Different source, executable and host prevent a measured timing-gain claim. The completed e928 whole counts and packed-VS E16 pair retain their original identities and cannot replace these current counts. Historical opt-level3, 1.92x/doubling and roughly 1000x readings remain separately attributed; c309bb08b9af stays OPEN.

Established full-system security remains 0, target 120. Required construction, virtual-consumer, composition, Fiat-Shamir/extractor and other inherited claim gaps remain OPEN, including correctness-stream-copy and strict Keccak 4096 halt failure. The contracted tape and packed VS step 1/2 are present; experimental step 3 and later semantics are absent. Root owns integration/promotion and shared primitive changes.
