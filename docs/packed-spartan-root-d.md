# Packed Spartan construction: integrated root control

Source `2b2a9087` integrates the prover team’s step1/step2 packed engine repairs from3e0f34ec and07136278, on top of jointPCS and the contracted tape. It changes five mspartan files and leaves the verifier, transcript frames, proof encoding, field and parameters unchanged. It does not activate the separate virtual-consumer prototypes or discharge the remaining committed virtual segments. Whole-system security remains0,target120.

The initial binary matvec computes128 source rows in u128 bit lanes, including all nonzero residual coefficients on invalid assignments. Source-derived exact K linear forms are evaluated before full-F256 instance folds when their public operation bound is smaller; the old path remains beyond that crossing. The two outer engines share the inner witness fold only for identical witness source, suffix and full-F256 point. Exact segment restriction reuses that existing fold. No matrix row, coordinate, coefficient or constraint is dropped.

Root independently reviewed these identities and ran the full release workspace:588passed,0failed,2ignored. Fresh locked release,14selfchecks,current binding and34hash references pass. The full957404Bproof,155Bkey and public instance are byte identical to the preceding tape-contracted control on the same fixed e16 workload.

This single uninstrumented run uses65536rows/46057retired, root host947a2fce6346/AMD EPYC-Genoa/8CPUquota/16GiB and eight requested workers. It measures53.913059s elapsed,99.347700CPU seconds and1592208KiB lifetime peakRSS. The preceding tape-only run measured35.676796s elapsed and121.863431CPU seconds; scheduling variation is substantial, so these values establish no wall-time gain or paper-normalized speedup. Spartan sampledCPU is32.39s versus40.70s, a preliminary CPU comparison rather than a repeated independent stage benchmark. The worker’s separate three-pair local stage comparison retains its own source/hardware attribution.

| Stage | Elapsed s | CPU s | Core us/row | Ratio to paper whole-cycle budget |
|---|---:|---:|---:|---:|
| guest_exec | 0.133452 | 0.010000 | 0.153 | 0.10 |
| build_vs | 0.850021 | 0.700000 | 10.681 | 6.71 |
| prepare_pcs | 2.450964 | 3.900000 | 59.509 | 37.39 |
| prove_vs | 11.354424 | 32.390000 | 494.232 | 310.54 |
| twist_regs | 5.041636 | 5.610000 | 85.602 | 53.79 |
| twist_ram | 8.064941 | 13.310000 | 203.094 | 127.61 |
| tape | 0.792759 | 0.480000 | 7.324 | 4.60 |
| scan | 1.982505 | 2.340000 | 35.706 | 22.43 |
| state | 0.218783 | 0.210000 | 3.204 | 2.01 |
| shift | 1.970013 | 4.590000 | 70.038 | 44.01 |
| store | 3.330948 | 3.200000 | 48.828 | 30.68 |
| shout | 6.785204 | 16.940000 | 258.484 | 162.41 |
| assemble | 0.018962 | 0.010000 | 0.153 | 0.10 |
| pcs_total | 10.864894 | 15.620000 | 238.342 | 149.76 |
| serialize | 0.005092 | 0.000000 | 0.000 | 0.00 |
| cli_tail_selfverify_io | 0.048463 | 0.037700 | 0.575 | 0.36 |

Whole measured core cost is1515.926us/row versus the inferred paper whole-proof budget1.591512us/cycle. Actual field multiplication counts remain UNKNOWN until the separate instrumented worker run. Proc stage samples and marker arrivals are approximate; lifetime CPU and RSS come fromwait4. Current paper-scale2^20 performance and the inherited1.92x doubling statement remain unvalidated on this source.

The [stage receipt](../bench-results/d/packed-e16/stages.json), [core-cost ledger](../bench-results/d/packed-e16/core-costs.json), [freeze](../bench-results/d/packed-freeze/freeze.json) and [workspace count](../bench-results/d/packed-workspace.json) bind source and workload. The frozen prover is13fcf3a19f981d22c12f3964d948ef0624b8e513be8dbc4feb755fecae855e12. Rerun quick_release with this freeze, the same e16 program/input, a fresh output path, `--protocol totalpcs-v5 --tape-mode contracted`. Honest, modified-proof and changed-request verification controls pass.

Required semantic gaps remain open, including full32bit byte-address RAM semantics and authentication of ECALL register11 (a1), identified by the independent endpoint audit. Host checks cannot replace those constraints. These exact-message prover improvements preserve the incumbent relation; they do not supply its missing whole-system proof.
