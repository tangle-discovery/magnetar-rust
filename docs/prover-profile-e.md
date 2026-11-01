---
kind: check
---
# Exact current memory release profile — run e

Frozen main production source `8158e5b` completes the genuine 2^16 diagnostic and all honest/rejection controls: **72.794832304 s elapsed, 182.762298 CPU s, 1,970,080 KiB kernel peak RSS, 1,010,164 proof bytes and a 155-byte key**. It has 65,536 rows and 46,057 retired instructions, on the same root hardware, compiler, ELF and seed as the earlier profiles. Cost is **2,788.731354 core us/cycle**, versus the paper's whole-prover 1.666667. Twelve stages exceed that budget. The integrated memory repair has passed 595 workspace tests and the native release controls; full-system security remains 0, target 120, and the outside check remains NOT SOLVED.

[Current stage table, work units, before/after byte table, limitations and evidence](memory-construction-e.md). Current 2^20/2^22 results remain UNKNOWN. Historical source-bound measurements below are retained without a speed or paper-parity claim.

# Earlier exact A1 release profile — run e

The full-width ECALL repair is active in the exact frozen build fd909ff (production integration 95603f8). It completes honest verification and changed-proof/output/key/request rejection on 65,536 rows, with 46,057 retired/active instructions and 19,479 halted rows. Established end-to-end security remains 0, target 120. The fixed outside check remains NOT SOLVED. [Component construction and byte table](ecall-authentication-e.md).

Same root Sandbox sandbox-75873d473fb4, Intel Core i7-8700 at 3.20 GHz, eight-CPU quota, 16 GiB limit, Rust 1.90.0. Same ELF and seed as the baseline below. Lifetime: 63.212516591 s elapsed, 153.268296 CPU s, 1,594,112 KiB kernel wait4 peak RSS; average observed parallelism 2.424651. The separately measured sampler used 1.509363 CPU s. Proof 960,668 bytes, key 155 bytes; proof SHA256 5230411226b50addabe03fae7d5541b1b173411ce8bf09ad6fa93647feb63d61.

Paper whole-prover cost model: 12 cores / 7.2 million cycles/s = 1.666667 core microseconds/cycle. This run spends 2,338.688599 core microseconds per trace cycle. Twelve stages individually exceed the whole budget. All remain construction-rebuild assignments. A single serial observation per version cannot attribute the changed elapsed time to this repair. No speed gain or paper parity is claimed.

| Stage | CPU s | Core us/cycle | Elapsed s | Sampled peak RSS KiB | CPU parallelism |
|---|---:|---:|---:|---:|---:|
| guest_exec | 0.020000 | 0.305 | 0.095873 | 3812 | 0.209 |
| build_vs | 1.320000 | 20.142 | 1.397247 | 50700 | 0.945 |
| prepare_pcs | 11.730000 | 178.986 | 5.908883 | 788896 | 1.985 |
| prove_vs | 54.910000 | 837.860 | 17.622299 | 713756 | 3.116 |
| twist_regs | 7.850000 | 119.781 | 6.497901 | 746076 | 1.208 |
| twist_ram | 18.240000 | 278.320 | 11.085695 | 745828 | 1.645 |
| tape | 0.720000 | 10.986 | 0.793992 | 709016 | 0.907 |
| scan | 3.000000 | 45.776 | 1.874479 | 735420 | 1.600 |
| state | 0.300000 | 4.578 | 0.299323 | 715584 | 1.002 |
| shift | 6.590000 | 100.555 | 2.039179 | 721060 | 3.232 |
| store | 3.220000 | 49.133 | 3.214410 | 980076 | 1.002 |
| shout | 23.690000 | 361.481 | 4.402803 | 1033536 | 5.381 |
| assemble | 0.010000 | 0.153 | 0.010456 | 711456 | 0.956 |
| pcs_total | 21.600000 | 329.590 | 7.909328 | 1595312 | 2.731 |
| serialize | 0.000000 | 0.000 | 0.004488 | 70648 | 0.000 |
| cli_tail_selfverify_io | 0.068296 | 1.042 | 0.056158 | 71104 | 1.216 |

Work units from a newly compiled source-matched native trace/relation probe: binary relation 65,536 instances, 8,192 constraint capacity, 4,096 witness bits per row; A/B/C nonzero entries 7,523/7,397/811. Before the repair these were 7,454/7,336/811. The field relation remains 68/3,138/192 entries at the same dimensions. Witness geometry is 268,435,456 bits. The prepared Mosaic has 59 components, 455,082,048 component bits, padded to 536,870,912 bits and 4,194,304 packed F128 elements. Its source inventory is archived. These are geometry counts, not measured arithmetic-operation counts; field-operation counts remain UNKNOWN. Parallelism and observed thread maxima remain in the raw report.

The cached-probe path now requires every production dependency to match its source receipt, rather than just mvm. A known stale pre-repair probe is refused before any freeze directory is written. The new probe is compiled from the gated production libraries, and its source/binary/build-command hashes are retained.

Stage CPU and elapsed boundaries use asynchronous process samples/pipe arrivals reconciled to wait4 lifetime CPU. Stage RSS is a sampled lower bound, not an exact peak; the largest sample is 1,595,312 KiB, 1,200 KiB above the kernel lifetime value from a different counter. Scheduling and pipe delay affect attribution. Short-stage zero sampled CPU is below resolution. There was no concurrent root build or native test during profiling.

The main release controls pass after integration; source-equivalent isolated workspace testing passed 592 tests with 0 failures and 2 ignored, including three new source/range scenarios. [Raw verified archive](../bench-results/e/a1-evidence/manifest.json.md) retains the freeze, gate commands, raw profiles, complete current proof, key, workload/seed, all rejections and byte accounting. Reconstruct with:

```sh
cat bench-results/e/a1-evidence/part-*.b64 | base64 -d | tar -xJ
```

Current 2^20 and 2^22 measurements for this exact root A1 build remain UNKNOWN. The proof-size lead has separately completed a pre-A1 c69-source 2^20 diagnostic: 1,189,212-byte proof, 155-byte key, 732,652 retired instructions/1,048,576 rows, 633.661728 s elapsed, 2,211.919253 CPU s and 6,842,396 KiB peak RSS. That separate build is byte evidence, not this release’s stage profile or a paper-rate comparison.

The earlier root baseline remains below with its original source and full evidence.
# Earlier exact-build baseline — run e

The pre-A1 production source completes a genuine2^16-row diagnostic, with honest verification and changed-proof/output/key/request rejection. It remains an uncertified research implementation: established end-to-end security0,target120. The unchanged success check is not SOLVED.

Measured source8447f9c (production crates identical to c69deb1), Rust1.90.0,opt-level3/thinLTO/4codegenunits. Actual root Sandbox sandbox-75873d473fb4 on IntelCorei7-8700@3.20GHz,8CPUquota,16GiB. Native command, binaries, compiler,ELF,input and production files are pinned in the [archived native receipt](../bench-results/e/root-e16-evidence/manifest.json.md). This is a separate build/host from the AMD inherited profile and the lead's Rust1.93 experiment; no timing gain across them is credited.

The frozen native command uses fibonacci-scale.e16.elf, seed cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 and--cycles65536. It has65536micro rows,46057retired/active rows and19479halted rows:70.2774%active. Trace geometry and relation/component inventories are in trace-work.txt inside the archive. It is not a short halted workload padded to a claimed genuine execution.

Lifetime:47.555136468s elapsed,149.472938CPU seconds,1592336KiB kernel wait4peakRSS,3.14315observed average CPU parallelism. The sampler consumes1.01359CPU seconds separately and is excluded from child CPU. The proof is957404B, key155B, proofSHA256a05e97f57018dc17ce444fe020f2aeec5e56a77f6a1d0df7f931f7dd17e99ccc. Independent proof-size generation produced exactly the same proof bytes for this input; that corroborates bytes, not a cross-host speed claim.

Paper headline cost model:12cores/7.2Mcycles/s=1.6666667microseconds of core time per cycle for the entire prover. Our diagnostic uses2280.7760315microseconds core/cycle including guest/trace and CLI self-verification. Every stage above that entire budget is a construction-rebuild assignment; it does not have its own separate budget in the paper. Different machine, security and measurement scope remain explicit.

| Stage | CPU s | Core us/cycle | Elapsed s | Sampled peak RSS KiB | Observed CPU parallelism |
|---|---:|---:|---:|---:|---:|
| guest_exec | 0.000000 | 0.000 | 0.047811 | 4264 | 0.0 |
| build_vs | 0.980000 | 14.954 | 0.978230 | 51092 | 1.002 |
| prepare_pcs | 11.150000 | 170.135 | 4.647237 | 789152 | 2.399 |
| prove_vs | 52.770000 | 805.206 | 11.789515 | 713936 | 4.476 |
| twist_regs | 6.880000 | 104.980 | 3.511247 | 743572 | 1.959 |
| twist_ram | 15.570000 | 237.579 | 4.076236 | 742404 | 3.82 |
| tape | 0.860000 | 13.123 | 0.879837 | 708988 | 0.977 |
| scan | 2.770000 | 42.267 | 1.280915 | 735888 | 2.163 |
| state | 0.260000 | 3.967 | 0.260615 | 715768 | 0.998 |
| shift | 5.900000 | 90.027 | 1.644181 | 721244 | 3.588 |
| store | 3.300000 | 50.354 | 3.322715 | 980200 | 0.993 |
| shout | 27.100000 | 413.513 | 5.702957 | 1033732 | 4.752 |
| assemble | 0.010000 | 0.153 | 0.011441 | 711592 | 0.874 |
| pcs_total | 21.850000 | 333.405 | 9.331632 | 1593184 | 2.341 |
| serialize | 0.000000 | 0.000 | 0.004374 | 71048 | 0.0 |
| cli_tail_selfverify_io | 0.072938 | 1.113 | 0.066195 | 71144 | 1.102 |

Stage CPU comes from asynchronous/proc snapshots reconciled to wait4 lifetime CPU, not per-thread hardware tracing. Arrival times include pipe/scheduler delay. Stage RSS is sampled and cannot establish exact peaks; the largest/proc sample1593184KiB differs from the kernel lifetime1592336KiB. Zero sampledCPU in a short stage means below sampler resolution. Raw events/samples and process/thread observations are preserved. Field-operation counts for this exact current run remain UNKNOWN; raw work geometry is measured separately by the source-bound trace probe. The report never manufactures work counts from elapsed time.

VirtualSpartan,Shout,PCS,RAM,preparation,registers and shifts are the top seven core costs; each alone exceeds the whole-paper budget. Twelve stages exceed it in total. Source-faithful uncommitted virtual consumers, sharedPCS construction, memory and lookup representations are the active repairs. Existing tape contraction and packedSpartan are retained; no micro-kernel program or unsupported security claim is introduced.

Before/after this benchmark-only change: complete proof957404→957404B,key155→155B, no protocol/parameter change. Current2^20 and2^22 results for this exact root build remain UNKNOWN because those native runs have not completed; the lead's separate-build profile and the retained d diagnostics keep their own identities. All paper-scale metric rows remain open.

Checks: frozen native exits0; honest accepts. Changed proof rejects at totalPCS joint evaluation; changed output at VS RoundSumMismatch; wrong key at program identity; changed request65535 at exact requested-cycle binding. Key/public/proof/trace agreement checks pass. Offline locked build,589workspace tests(0failed,2ignored),native selfcheck14/14with0skip,current binding and34FIPS outputs pass. These are development controls, not the missing full-system knowledge/extraction/Fiat-Shamir certificate or an OS access-denial jail.

Reconstruct retained raw evidence from a checked-out workspace:

```sh
cat bench-results/e/root-e16-evidence/part-*.b64 | base64 -d | tar -xJ
```

The manifest pins each part, archive and every extracted file. Root independently decoded the archive and matched all27file hashes. The exact source-frozen runner and full command are in the archive's meta/freeze receipts. For a fresh execution, first build the same Rust release, create a fresh freeze with benches/prover-profile/freeze_release.py, then run quick_release.py with--protocol totalpcs-v5 and an unused output directory. Its four rejection controls and the calibrated richer core-cost reporter gate finalization.
