Measured rc5 true-trace verifier growth: MATCHED_SOURCE_MEASURED_GROWTH_PASS.

Source `b8dc4a934c62acc9bc0d963743b202cfc35027ef`. Full-system established security: 0 bits. The later root-main counter-guard revision is outside this measurement.

Whole-process: exec, loading, parsing and verification; one warmup plus median of three trials. RSS is each process’s whole-lifetime high-water mark.

| log2(T) | Retired | Halted | Proof B | VK B | Wall ms | CPU ms | RSS KiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 12 | 4091 | 5 | 750556 | 155 | 51.053 | 50.848 | 15200 |
| 14 | 16382 | 2 | 817116 | 155 | 47.750 | 47.556 | 15608 |
| 16 | 65532 | 4 | 957404 | 155 | 51.694 | 51.554 | 15952 |
| 18 | 262142 | 2 | 1038780 | 155 | 54.824 | 54.649 | 16352 |
| 20 | 1048572 | 4 | 1189212 | 155 | 65.288 | 65.053 | 16736 |

In-process: file loading outside timing; every cell is median wall / CPU milliseconds after one warmup and three trials. CPU includes process-clock counter overhead. The decoded core borrows retained decoded objects; its private assembly is generated from the exact production body with decoder substitutions and one output-geometry consistency guard. All cryptographic routines remain the shared public APIs. Different timer boundaries establish no speedup.

| log2(T) | VK parse | Public parse | Proof parse | Encoded API | Decoded core | Helper lifetime RSS KiB |
|---:|---:|---:|---:|---:|---:|---:|
| 12 | 0.000080 / 0.002654 | 0.001573 / 0.004166 | 3.930036 / 3.933724 | 16.071716 / 16.074065 | 15.863564 / 15.865722 | 16984 |
| 14 | 0.000040 / 0.001422 | 0.000981 / 0.002363 | 1.982010 / 1.984208 | 21.542387 / 21.546138 | 18.544987 / 18.547827 | 17456 |
| 16 | 0.000110 / 0.003475 | 0.002654 / 0.006129 | 4.821290 / 4.825542 | 18.024952 / 18.027306 | 18.817227 / 18.818984 | 18080 |
| 18 | 0.000090 / 0.002684 | 0.002364 / 0.004967 | 3.576744 / 3.580023 | 21.852304 / 21.854941 | 19.708551 / 19.710963 | 18632 |
| 20 | 0.000030 / 0.001051 | 0.000641 / 0.001683 | 2.052525 / 2.054083 | 18.977128 / 18.979465 | 18.097751 / 18.099995 | 19200 |

Whole-process e20/e12 growth: wall 1.2788×; CPU 1.2794×. Decoded adapter growth: wall 1.1408×; CPU 1.1408×. These are separate same-boundary ratios.

All five honest cases and twenty-five rejection cases passed. Encoded and decoded outcomes agree. A malformed typed-proof control may reject during parsing; its core timer is recorded as unavailable, rather than fabricated. Every honest decoded-core row has four real calls. All 180 native logs include Landlock program-read denial receipts. The e20 prover launched once; no v4 prove was run.
