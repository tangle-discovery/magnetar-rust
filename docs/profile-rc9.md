---
kind: check
---
# Exact rc9 build, 65,536-row stage profile (root sandbox)

Source 3bc93b91 (the floor-regime code of release candidate 9), `cargo build --release --offline --locked` with Rust 1.99.1, prover binary sha256 e578487430c9…. Root sandbox sandbox-b27b81283b3b: Intel Core i7-8700 at 3.20 GHz, 8 CPUs by quota, no other load during the run. Guest `guests/scale/bin/fibonacci-scale.e16.elf` at `--cycles 65536` with a fresh seed: 65,536 trace rows, 46,057 retired instructions (the rest are halted padding). Instrument: `python3 scripts/stage-profile.py --program guests/scale/bin/fibonacci-scale.e16.elf --cycles 65536 --label rc9-e16-fib --out bench-results/root-20261102a/profile`.

| Whole prove | Value |
|---|---:|
| Elapsed | 97.66 s |
| CPU (user+system, kernel wait4) | 192.61 s |
| Peak RSS (kernel wait4) | 1,969,556 KiB |
| Proof bytes | 1,010,164 |
| Core-us per retired cycle (the Lab's bar metric) | 4,181.9 |
| Core-us per trace row | 2,938.9 |
| Paper whole-prover budget | 1.667 |

Per-stage wall from the prover's own timing marks; the last column splits the lifetime CPU by wall share, so a stage that runs more threads than average is under-attributed and a serial stage over-attributed. It ranks the stages; the exact per-stage CPU needs the sampled instrument in benches/prover-profile.

| Stage | Wall s | Share | Est. core-us per retired cycle |
|---|---:|---:|---:|
| prove_vs | 35.19 | 29.7% | 1,242.9 |
| pcs_total | 24.10 | 20.4% | 851.1 |
| twist_ram | 13.97 | 11.8% | 493.4 |
| shout | 10.57 | 8.9% | 373.4 |
| prepare_pcs | 9.38 | 7.9% | 331.3 |
| twist_regs | 7.81 | 6.6% | 275.9 |
| shift | 7.05 | 6.0% | 249.2 |
| store | 4.74 | 4.0% | 167.3 |
| scan | 3.03 | 2.6% | 107.1 |
| build_vs | 1.42 | 1.2% | 50.2 |
| tape | 0.72 | 0.6% | 25.4 |
| state | 0.41 | 0.3% | 14.6 |
| serialize, assemble | 0.00 | 0.0% | 0.2 |

Reading: the same source on the run-e root box (also an i7-8700, 8 CPUs) measured 182.76 CPU s and 72.79 s elapsed for the same guest and the same 1,010,164 proof bytes; the CPU agrees within 5%, the wall differs with scheduling. The operator's reading of 45f0856 on drew-gtr-pro (16 cores) is 1,716 core-us per cycle on a 2^16 trace retiring 65,531 rows; that workload retires every row, so its per-cycle and per-row figures coincide, and it runs on a different host, so no ratio between the two is a speedup or a regression. The floor-regime change touches no proving code path for a guest that halts inside its request, so this table is also the 45f0856 table for this host.

What it says for the plan: the first four stages (Virtual Spartan, the PCS commit and evaluation, the RAM Twist, Shout) are 71% of the time and each alone is hundreds of times the paper's whole budget; they are the prover-rate team's W1, W2, W3 and W4 in that order.
