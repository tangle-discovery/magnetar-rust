# Warm verify ladder at the lagfold HEAD (42da8b0) — the byte-identical ceiling

Owner: s8 verify-lagfold. Gate request 1792941323 (beelink2), 2026-10-25,
`MAGNETAR_VERIFY_REPEAT=7` in-process warm verify on the committed artifacts
(run 1 = warmup, median of runs 2..7 reported; run lists in
warm-ladder-42da8b0.csv). Host psi-guarded per rung (QUIET=25).

| shape | rung | warm median ms | min ms |
|---|---|---|---|
| fibonacci-scale | e12 | 12.82 | 12.39 |
| fibonacci-scale | e16 | 23.69 | 19.82 |
| fibonacci-scale | e18 | 39.47 | 36.07 |
| fibonacci-scale | e20 | **124.05** | 112.19 |
| stream-copy-scale | e12 | 14.92 | 13.38 |
| stream-copy-scale | e20 | **135.47** | 123.32 |
| tapeflood-scale | e12 | 17.38 | 15.39 |
| tapeflood-scale | e14 | 19.51 | 17.37 |
| tapeflood-scale | e16 | 31.30 | 28.13 |

Warm growth e12 -> e20: **fibonacci 9.68x, stream-copy 9.08x** (tapeflood
e12->e16 1.80x — its table geometry is flat across those rungs; the growth
step sits at e18-e20 with the lag19/21 levels). Earlier contended-window
tape run at the pre-invert tree (024fcc8) read stream-copy 7.33x — the
ratio is WORSE on quieter hosts because the serial base (parse, absorb,
Merkle, ringswitch) drops while the threaded 2^{mu}-fold stays saturating:
the ~9x reading is the INTRINSIC growth at this code point.

Attribution at fib e20 (same run): lag21:fused 91 ms + lag18 18 ms +
lag15 4 ms of the 124 ms — the Theta(2^{mu}) rational eq-fold remains
~91% of the scaling gap, at the scalar-CLMUL ceiling (lagbench: 4.87 ns
independent K-mul; VPCLMULQDQ measured 1.56x SLOWER on this silicon by
s6's K2; cpu probe: no avx512f).

Landed byte-identical kernel deltas vs rc2 (all pinned, tests green):
4-accumulator eq-dot (F256-mul latency chains), chunked-4 Montgomery
invert_slice (dependent-chain latency), lag-fused timer fix. Combined
effect vs the rc2 probe (15.92x at the hidden check's regime): ~1.6x.
The hidden clause (<= 8x) and rc3's bar (<= 4x) are NOT met by
byte-identical work; the algebraic obstruction (see
pages/magnetar-rust/work/verify-scale/lagfold/) proves why, and route A
(the paper's tensor-basis encoder, same code space, bytes move) is the
spec'd exit.
