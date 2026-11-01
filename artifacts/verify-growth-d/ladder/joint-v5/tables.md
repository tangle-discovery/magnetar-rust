Current-source true-trace verifier growth: UNKNOWN.

Source `62beb81228ceee4b4e23e453912b254a4f4640a5`. Full-system established bits: 0. The fully decoded verification timer remains UNKNOWN because the public verifier takes proof bytes.

Whole-process measurements include exec, input loading, parsing and verification. Values are medians of three processes after one warmup. RSS is each process’s lifetime Linux high-water mark.

| log2(T) | Retired | Halted | Proof B | VK B | Wall ms | CPU ms | RSS KiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 12 | 4091 | 5 | 750556 | 155 | 39.767 | 39.470 | 15236 |
| 14 | 16382 | 2 | 817116 | 155 | 58.739 | 58.511 | 15596 |
| 16 | 65532 | 4 | 957404 | 155 | 55.370 | 53.657 | 16080 |
| 18 | 262142 | 2 | 1038780 | 155 | 49.801 | 48.059 | 16292 |

In-process measurements load files outside every timer. Each cell is wall / CPU milliseconds, median of three calls after one warmup. The API call includes its own proof decoding; parsing times are never subtracted. These timer boundaries describe different work and establish no speedup.

| log2(T) | VK parse | Public parse | Envelope parse | Full proof parse | Verify API incl. decode | Helper lifetime RSS KiB |
|---:|---:|---:|---:|---:|---:|---:|
| 12 | 0.000060 / 0.001502 | 0.002965 / 0.004306 | 0.145689 / 0.147892 | 2.172254 / 2.174603 | 26.169804 / 26.136776 | 15316 |
| 14 | 0.000110 / 0.001432 | 0.002774 / 0.003906 | 0.063085 / 0.053640 | 2.279675 / 1.900321 | 20.233066 / 20.133228 | 15784 |
| 16 | 0.000040 / 0.001222 | 0.002043 / 0.003114 | 0.024617 / 0.025929 | 1.677269 / 1.679090 | 18.614147 / 18.592185 | 15876 |
| 18 | 0.000030 / 0.001101 | 0.001242 / 0.002314 | 0.024847 / 0.026139 | 1.890849 / 1.892560 | 21.495779 / 21.502422 | 16288 |

Every completed row passed honest acceptance plus wrong proof, output, key, request and v4-proof rejection. Each case retains a process warmup plus three trials, and an in-process warmup plus three trials. Every native verification log includes a Landlock program-read denial canary.

Missing rungs: e20. A missing source-specific e20 ownership decision gates proving; a running receipt is pending, never failed. Terminal-v4 remains frozen and contributes no v5 growth ratio.
