---
kind: check
---
# Exact-build prover baseline — run e

The current production source completes a genuine2^16-row diagnostic, with honest verification and changed-proof/output/key/request rejection. It remains an uncertified research implementation: established end-to-end security0,target120. The unchanged success check is not SOLVED.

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
