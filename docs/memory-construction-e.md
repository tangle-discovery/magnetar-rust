---
kind: check
---
# Full-width memory construction and exact release measurements

Main production source `8158e5b5888322c2f467f4e840575aec44839bde` integrates the full-width register/RAM address consumers, sparse initial memory and the existing full-width ECALL A1 proof. It passes the checked component and native controls below. Established complete-system security remains **0 bits, target 120**. The fixed outside check still fails on the strict Keccak workload; this component milestone supplies no outside acceptance or paper parity.

## What is now checked

BinaryTwist's address checks now discharge their terminal values to independently identified execution columns. Register ports authenticate their fetch indices and ECALL register choices. RAM ports authenticate the 29-bit word address from the full 32-bit byte address. A separate idle selector occupies bit 29, so address zero remains a real address. Three ten-bit chunks cover the resulting 30-bit selector. One-hotness alone does not identify which cell was accessed; the new address consumers supply that link.

Initial RAM is a sorted sparse table of 128-bit records: 64 value bits and 29 address bits, with unused bits zero. At least 64 slots are allocated; allocation follows occupied words rather than the highest address. Its evaluation reduction checks slot membership and returns value/address claims against the same initial-memory commitment. `vk.log_words_ram` now describes packed 128-bit slots; the independent binding helper uses this geometry too.

The `MEM4` envelope contains the Twist proof, all address consumers and all sparse-initial-memory reductions. The existing `RGA1v001` envelope wraps that complete construction and A1. The shared Mosaic evaluation argument receives every returned source claim. Claims name the original full-layout component index, with an exact-component marker; repeated component codes and equal-sized ALU cubes cannot substitute for that identity. The C3 transcript domain changes with this construction. One joint Mosaic evaluation argument remains; these local source checks do not establish its full extraction or composition theorem.

Source-equivalent isolated testing completed **595 tests, zero failures, two ignored**, across 68 suites. Six focused scenarios cover the A1 source/range checks, independently evaluated address-source residuals, sparse initialization and caller-owned Twist requests. All four main release baseline gates pass: offline build, native 14-case control, current binding and 34 hash references. The earlier binding-helper failure and its sparse-geometry correction are retained in the raw evidence.

The main 31-address guest reaches address zero and each architectural word-address bit. Its honest proof and reference output pass; four proof flips and changed input, output, key and request reject. It produces **853,316 proof bytes**, a 155-byte key and proof SHA256 `1b84a57a729746d5d660bd277ae8f36992bc423d0b796141fc37be6ca874fe31`. The unchanged all-length ECALL guest accepts lengths 1..8 and rejects invalid 0, 9, bit-8 and bit-63 length aliases, along with changed proof/output/key/request.

The independently constructed dense source oracle checks every emitted address-source value against its exact component. Mutating a high address limb or a required source column is rejected or fails that oracle. This is a focused component regression; no accepted dishonest end-to-end proof is claimed.

## Byte accounting before and after

Same all-length ECALL ELF and seed, 21 retired instructions, 32 trace rows, requested ceiling 4096. The former A1 construction has 437,232 bytes; the memory construction has **486,668 bytes**, an increase of **49,436**. The public result is unchanged; both verifying keys occupy 155 bytes and have different contents. Both honest proofs and their rejection controls pass. Every byte is accounted independently from raw proof slices and hashes.

| Section | Before bytes | After bytes | Change |
|---|---:|---:|---:|
| requested_cycles | 4 | 4 | +0 |
| VS | 7,828 | 7,828 | +0 |
| registers | 43,048 | 47,812 | +4,764 |
| RAM | 68,168 | 91,368 | +23,200 |
| tape | 25,880 | 25,880 | +0 |
| scan | 19,224 | 19,224 | +0 |
| state | 1,944 | 1,944 | +0 |
| shift | 5,000 | 5,000 | +0 |
| store | 3,668 | 3,668 | +0 |
| Shout | 3,544 | 3,544 | +0 |
| Mosaic | 258,864 | 280,336 | +21,472 |
| Framing | 60 | 60 | +0 |
| Whole proof | 437,232 | 486,668 | +49,436 |

These costs buy the declared memory representation and source-binding checks. They are not an encoding improvement. The current large-proof result below is a separate genuine execution, rather than padding this short guest.

## Exact 2^16 profile

The frozen main source runs on root Sandbox `sandbox-75873d473fb4`, Intel Core i7-8700 at 3.20 GHz, eight-CPU quota, 16 GiB limit, Rust 1.90.0. It uses the same Fibonacci ELF and seed as the two earlier root profiles: **65,536 rows, 46,057 retired/active instructions, 19,479 halted rows**. The run consumes **72.794832304 s elapsed, 182.762298 CPU s, 1,970,080 KiB kernel wait4 peak RSS**, with average observed parallelism 2.510649. Proof **1,010,164 bytes**, key 155 bytes; proof SHA256 `5260018707cb66482a2dd7591c9a0adef4c4b3ca4bf260df7de185a233f3ee61`. Honest verification and all four rejection controls pass.

The paper's whole-prover model is 12 cores / 7.2 million cycles/s = **1.666667 core microseconds per cycle**. This run costs **2,788.731354 core microseconds per trace cycle**. Twelve stages individually exceed the entire budget. Their construction rebuilds remain assigned to the active teams. This repair increases measured cost and proof size; one observation per source cannot isolate scheduling effects or establish a causal timing difference.

| Stage | CPU s | Core us/cycle | Elapsed s | Sampled peak RSS KiB | CPU parallelism | Observed threads |
|---|---:|---:|---:|---:|---:|---:|
| guest_exec | 0.020000 | 0.305 | 0.087777 | 4176 | 0.228 | 5 |
| build_vs | 1.210000 | 18.463 | 1.269439 | 54604 | 0.953 | 1 |
| prepare_pcs | 23.700000 | 361.633 | 7.064953 | 1493824 | 3.355 | 9 |
| prove_vs | 53.790000 | 820.770 | 12.867666 | 1336572 | 4.180 | 9 |
| twist_regs | 9.440000 | 144.043 | 7.736970 | 1370108 | 1.220 | 10 |
| twist_ram | 22.540000 | 343.933 | 14.947970 | 1396228 | 1.508 | 10 |
| tape | 0.980000 | 14.954 | 1.161026 | 1332440 | 0.844 | 13 |
| scan | 3.280000 | 50.049 | 3.558900 | 1362076 | 0.922 | 9 |
| state | 0.370000 | 5.646 | 0.397029 | 1339164 | 0.932 | 9 |
| shift | 6.730000 | 102.692 | 2.759058 | 1344688 | 2.439 | 17 |
| store | 3.780000 | 57.678 | 4.109674 | 1603672 | 0.920 | 9 |
| shout | 26.020000 | 397.034 | 5.068521 | 1657040 | 5.134 | 17 |
| assemble | 0.020000 | 0.305 | 0.021182 | 1335048 | 0.944 | 9 |
| pcs_total | 30.820000 | 470.276 | 11.692146 | 1970808 | 2.636 | 17 |
| serialize | 0.010000 | 0.153 | 0.003221 | 72072 | 3.104 | 9 |
| cli_tail_selfverify_io | 0.052298 | 0.798 | 0.049300 | 72576 | 1.061 | 9 |

Stage CPU boundaries come from asynchronous process samples and pipe arrivals reconciled to kernel wait4 lifetime CPU. Stage RSS samples are lower bounds, not exact peaks. Short stages approach the sampling resolution. The sampler's own resource use is reported separately in raw evidence. No root build or native test ran concurrently with the measured prover.

The newly compiled, source-matched probe reports 65,536 binary/field instances, constraint capacity 8,192, 4,096 witness bits per row and 4,095 public slots. Binary A/B/C nonzeros are 7,523/7,397/811; field nonzeros are 68/3,142/192. The witness contains 268,435,456 bits. Mosaic contains 59 components and 656,408,640 component bits, padded to 2^30 bits and 8,388,608 packed F128 elements. Its top encoding dimensions are (17,6) and (12,5), at 149 queries and rate 1/8 in the tensor basis. These are work geometry counts; measured arithmetic-operation counts remain **UNKNOWN**.

Independent byte conservation also passes on the full 1,010,164-byte proof. Mosaic occupies 674,192 bytes. Three partial query levels give a conditional query-only union bound of 122.096212 bits; full-system established security stays zero. The 2^20 and 2^22 measurements for this exact memory construction remain **UNKNOWN**. Earlier source measurements retain their own identities.

## Remaining premises and reproduction

Natural load/store alignment and rejection of stores into instruction memory still need a complete proof-source argument or additional constraints. Honest interpreter fault rejection does not prove that coverage. Data effective-address arithmetic currently reduces modulo 2^32; high control-target rejection is a separate rule. The existing RAM constructor owns the remaining fault audit. Virtual Spartan still commits intermediate virtual segments. Complete reduction, extraction and Fiat–Shamir composition at 120 bits remain open. These findings are recorded in `gaps.json` and the open-blocker list; no parameter arithmetic closes them.

The [verified evidence archive](../bench-results/e/memory-evidence/manifest.json.md) contains gate commands/results, full workspace logs, source and binary/compiler receipts, the complete native proofs, keys, workloads, seeds, raw profile samples/events, rejection logs and byte tables. Compiled executables are excluded, with their hashes and offline build bindings retained. Decode from the repository root:

```sh
cat bench-results/e/memory-evidence/part-*.b64 | base64 -d | tar -xJ
```

Each archived file and part has a SHA256 in the manifest. The published parts were decoded and every extracted file was rehashed before declaring the milestone. The outside verdict remains a failure; acceptance and paper performance require further work.
