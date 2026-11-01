Current-source true-trace verifier growth: MATCHED_SOURCE_MEASURED_GROWTH_PASS.

Source `b8dc4a934c62acc9bc0d963743b202cfc35027ef`. Full-system established bits: 0. The fully decoded verification timer remains UNKNOWN because the public verifier takes proof bytes.

Whole-process measurements include exec, input loading, parsing and verification. Values are medians of three processes after one warmup. RSS is each process’s lifetime Linux high-water mark.

| log2(T) | Retired | Halted | Proof B | VK B | Wall ms | CPU ms | RSS KiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 12 | 4091 | 5 | 750556 | 155 | 63.115 | 62.995 | 15316 |
| 14 | 16382 | 2 | 817116 | 155 | 46.138 | 45.934 | 15576 |
| 16 | 65532 | 4 | 957404 | 155 | 40.473 | 40.190 | 16060 |
| 18 | 262142 | 2 | 1038780 | 155 | 54.590 | 54.401 | 16248 |
| 20 | 1048572 | 4 | 1189212 | 155 | 68.322 | 68.042 | 16736 |

In-process measurements load files outside every timer. Each cell is wall / CPU milliseconds, median of three calls after one warmup. The API call includes its own proof decoding; parsing times are never subtracted. These timer boundaries describe different work and establish no speedup.

| log2(T) | VK parse | Public parse | Envelope parse | Full proof parse | Verify API incl. decode | Helper lifetime RSS KiB |
|---:|---:|---:|---:|---:|---:|---:|
| 12 | 0.000040 / 0.001102 | 0.001292 / 0.002354 | 0.028413 / 0.029785 | 1.771480 / 1.773612 | 18.039109 / 18.041778 | 15256 |
| 14 | 0.000040 / 0.001091 | 0.001352 / 0.002434 | 0.019680 / 0.020982 | 1.683208 / 1.684899 | 17.236697 / 17.239253 | 15484 |
| 16 | 0.000090 / 0.002734 | 0.002624 / 0.005268 | 0.054932 / 0.057957 | 4.063576 / 4.067564 | 17.821569 / 17.823871 | 15996 |
| 18 | 0.000050 / 0.001142 | 0.001473 / 0.002564 | 0.025949 / 0.027281 | 1.669947 / 1.671749 | 18.886594 / 18.889940 | 16364 |
| 20 | 0.000201 / 0.003115 | 0.006399 / 0.009254 | 0.102725 / 0.105829 | 3.541582 / 3.462957 | 20.833100 / 20.837174 | 16844 |

Every completed row passed honest acceptance plus wrong proof, output, key, request and v4-proof rejection. Each case retains a process warmup plus three trials, and an in-process warmup plus three trials. Every native verification log includes a Landlock program-read denial canary.

Missing rungs: none. A missing source-specific e20 ownership decision gates proving; a running receipt is pending, never failed. Terminal-v4 remains frozen and contributes no v5 growth ratio.
