# Tape construction: root integration and matched profile

Source `61bb34e1` integrates the prover team’s `b776cd79` tape construction into the joint-v5 protocol. Public selectors are contracted before execution-column field folding. Packed witness columns are represented by exact runs, with the original small suffix handled by the shared compact sumcheck engine. Routed public bytes keep their existing support and every authenticated factor final. The verifier, transcript domain, degrees, claims and proof encoding are unchanged. This adds no reduction or error term; the inherited extraction, routing-support and whole-system obligations remain open. Established security stays0,target120.

Root independently reviewed the contraction/affine-run identities and passed13 tape tests, including dense reference comparison on arbitrary correlated columns, high F256 coordinates, run boundaries and varied output emission patterns. Fresh locked release,14selfchecks,current binding and34hash-output controls pass. The complete957404Bproof,155Bkey and public instance match each other and the preceding joint-v5 control byte for byte.

Both arms use one frozen executable8b8fdd9b0efa37543cd2c12d5354b0f6f44493044b646e4e765869a1adabff85, the same Fibonacci-scalee16 ELF/input,65536rows/46057retired, eight requested workers on root host947a2fce6346/AMD EPYC-Genoa/8CPUquota/16GiB. Order is contracted then legacy, one serial pair with no median. The legacy arm uses the preserved prover path via `--tape-mode legacy`; the contracted arm uses `--tape-mode contracted`. Both use `--protocol totalpcs-v5`.

| Metric | Legacy | Contracted |
|---|---:|---:|
| Tape elapsed seconds | 3.840847 | 0.548505 |
| Tape sampled CPU seconds | 15.740000 | 0.570000 |
| Tape core us/row | 240.173 | 8.698 |
| Whole elapsed seconds | 39.350778 | 35.676796 |
| Whole wait4 CPU seconds | 139.051969 | 121.863431 |
| Whole kernel peak RSS KiB | 1592504 | 1592384 |
| Whole core us/row | 2121.765 | 1859.488 |
| Proof bytes | 957404 | 957404 |

The paper-derived whole-proof budget is1.591512coreus/cycle. The contracted tape stage alone still costs about5.47times that budget; the whole prover remains about1168times it in this diagnostic. The experiment is smaller than the paper, has halted padding and different hardware/regimes. It supports this measured construction reduction, not a paper-bar claim. Per-stage field multiplication counts remain UNKNOWN pending the separately instrumented run. No counts are inferred from CPU.

Stage CPU comes from asynchronous proc samples, with10ms ticks; marker arrival includes scheduling latency and stage RSS observations are lower bounds. Lifetime CPU/RSS usewait4. Other root runs show substantial scheduling variation, so the earlier60.40s joint run is not used as this change’s wall-time baseline. The matched executable pair is the comparison.

The [pair receipt](../bench-results/d/tape-pair.json), [legacy stages](../bench-results/d/tape-legacy-e16/stages.json), [contracted stages](../bench-results/d/tape-contracted-e16/stages.json) and [freeze](../bench-results/d/tape-freeze/freeze.json) bind the result. Rerun the existing quick_release command with this freeze, one fresh output per arm and the explicit tape mode. The measured source stays immutable even as later Spartan or ABI repairs land. Current paper-scale2^20 throughput/size and complete120bit security remain open.
