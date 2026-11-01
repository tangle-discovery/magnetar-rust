# Joint PCS integration: matched quick profile

Main source `6a125d0c` integrates the joint authenticated-fold construction; `62beb812` adds the explicit protocol ruler. This is a construction repair with an open extraction/composition obligation. The 577-test isolated workspace result applies to the same production files. Fresh integrated locked release, 14 selfchecks, current-binding controls and 34 hash-output checks pass. Established full-system security remains 0 bits against the unchanged 120-bit target.

Both quick runs use the same Fibonacci-scale e16 ELF, 32-byte input, output and byte-identical 155-byte key on host `947a2fce6346`, AMD EPYC-Genoa, 8-CPU quota, 16 GiB memory limit, with eight requested threads. They contain 46,057 retired instructions and 19,479 halted rows in 65,536 rows. These are single sequential measurements, without medians or controlled host-load repetitions; they establish no speedup. Neither is a true paper-scale 2^20 measurement.

| Protocol | Elapsed s | CPU s | Kernel peak RSS KiB | Proof bytes | Core us/row |
|---|---:|---:|---:|---:|---:|
| terminal-v4 | 62.742914 | 122.319787 | 1,592,404 | 879,988 | 1,866.452 |
| joint-v5 | 60.401585 | 118.385926 | 1,592,348 | 957,404 | 1,806.426 |

The 77,416-byte increase is entirely the Mosaic section length. Other section lengths are unchanged; the new transcript domain changes proof contents. The matched public instance and key bytes are unchanged. The [byte ledger](../bench-results/d/joint-v5-e16/bytes.json) reconciles every outer section and framing byte.

The paper Table3 Fibonacci rate of 7.54M cycles/s on 12 cores implies a whole-proof budget of 1.591512 core us/cycle. The following ratios compare each measured stage with that whole-proof budget, not with a published allocation for that individual stage. Hardware, field/security regime, trace occupancy and timing boundaries differ. Field multiplication counts are UNKNOWN pending the separate instrumented worker run; they are not inferred from elapsed or CPU time.

| Stage | Elapsed s | CPU s | Core us/row | Ratio to paper whole-cycle budget | Sampled RSS KiB | CPU/wall |
|---|---:|---:|---:|---:|---:|---:|
| guest_exec | 0.097468 | 0.010000 | 0.153 | 0.10 | 3860 | 0.10 |
| build_vs | 0.744951 | 0.630000 | 9.613 | 6.04 | 50932 | 0.85 |
| prepare_pcs | 2.396178 | 3.850000 | 58.746 | 36.91 | 788996 | 1.61 |
| prove_vs | 13.119141 | 39.450000 | 601.959 | 378.23 | 715112 | 3.01 |
| twist_regs | 5.000629 | 5.660000 | 86.365 | 54.27 | 744096 | 1.13 |
| twist_ram | 7.114131 | 13.300000 | 202.942 | 127.52 | 742832 | 1.87 |
| tape | 6.190911 | 12.390000 | 189.056 | 118.79 | 778224 | 2.00 |
| scan | 1.854996 | 2.360000 | 36.011 | 22.63 | 738084 | 1.27 |
| state | 0.204092 | 0.210000 | 3.204 | 2.01 | 716456 | 1.03 |
| shift | 2.010127 | 4.530000 | 69.122 | 43.43 | 721924 | 2.25 |
| store | 3.278029 | 3.170000 | 48.370 | 30.39 | 980880 | 0.97 |
| shout | 7.106764 | 16.930000 | 258.331 | 162.32 | 1051364 | 2.38 |
| assemble | 0.020096 | 0.020000 | 0.305 | 0.19 | 711568 | 1.00 |
| pcs_total | 11.178892 | 15.820000 | 241.394 | 151.68 | 1593100 | 1.42 |
| serialize | 0.008557 | 0.000000 | 0.000 | 0.00 | 70952 | 0.00 |
| cli_tail_selfverify_io | 0.076623 | 0.055926 | 0.853 | 0.54 | 71304 | 0.73 |

Stage CPU and RSS come from asynchronous proc sampling; RSS entries are observed lower bounds on stage peaks. Marker arrival times include pipe/scheduler latency. Kernel wait4 supplies lifetime CPU and peak RSS. The profile records raw events, samples, source hashes, commands, hardware and workload identities. The exact per-stage continuous peaks remain UNKNOWN.

The joint PCS stage costs 15.82 sampled CPU seconds, versus 15.73 for the preceding three opening intervals combined. These single-run values do not establish a performance gain. Spartan still costs 39.45 CPU seconds and tape 12.39; the construction teams continue their packed-witness, virtual-consumer and I/O reduction redesigns before microkernel tuning.

The frozen prover SHA-256 is `d76adcd5be2d537ad1cd2f59e57cfc3b67a42581bc5e73c001e421737a4d01a7`; production crates tree is `36f3fe2b8932ceaf181920702fc5c860c89d2282`. The [freeze](../bench-results/d/joint-v5-freeze/freeze.json) binds source and all three CLIs. It reuses a hashed trace probe only after confirming the complete mvm source is unchanged from its certified terminal-v4 source. The measurement runs already-built frozen CLIs; build and native-control runs completed before timing.

Command: `python3 benches/prover-profile/quick_release.py --input artifacts/prover-rate/d/profile/repaired-442edfa/input.bin --out bench-results/d/joint-v5-e16 --bin-dir bench-results/d/joint-v5-freeze/frozen-bin --probe bench-results/d/joint-v5-freeze/frozen-bin/trace-receipt --freeze bench-results/d/joint-v5-freeze/freeze.json --protocol totalpcs-v5`. Use a fresh output path to repeat. The explicit protocol requires exactly the joint stage sequence; the old default still requires the old sequence. Calibration rejects either protocol presented as the other.

Honest verification and changed-proof/request rejection pass after profiling. Current joint-v5 2^20/2^22 performance, complete verifier growth and the outside success check remain open. The separate terminal-v4 2^20 profile remains historical evidence, not a measurement of this source. The inherited 1.92x doubling claim and its dispute remain unresolved.
