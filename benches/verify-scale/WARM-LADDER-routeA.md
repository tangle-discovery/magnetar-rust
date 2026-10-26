# WARM-LADDER — Route A (tensor basis), 2026-10-26, owner s10 route-a

Warm in-process verify (MAGNETAR_VERIFY_REPEAT=7, median of runs 2..7),
quiet windows (PSI-gated), route-A proofs (seed c8b59506...), committed
artifacts under benches/verify-scale/<shape>/e<k>/. Gate 1793007821.

| shape | e12 | mid | top | growth (warm) | growth (compute-only) |
|---|---|---|---|---|---|
| fibonacci-scale | 14.36 ms | e16 15.93, e18 14.90 | e20 16.31 | **1.14x** | 1.20x |
| stream-copy-scale | 15.19 ms | — | e20 16.86 | **1.11x** | 1.25x |
| tapeflood-scale | 17.17 ms | e14 18.05 | e16 24.17 | **1.41x** | 1.25x |

vs the pre-Route-A warm readings at rc2 (the proven Theta(2^mu)
obstruction): fibonacci 12.82->124.05 = 9.68x, stream-copy 14.92->135.47
= 9.08x. The lag term that caused 91 ms of fib-e20's 124 ms is now
O(S(R+1)mu) products; the whole verify is flat in trace length.

Four numbers at e20 (HEAD windows; prove walls contended-host readings,
the interleaved A/B is the honest prove comparison):
- fibonacci e20: prove 1,351 cyc/s (A/B: e16 1.074x, e18 0.685x vs
  rc3-class base — condition 4 GREEN), proof 958,808 B = 936.3 KiB,
  verify warm 16.31 ms, peak RSS 7,126 MiB.
- stream-copy e20: 1,056 cyc/s, 996.0 KiB, 16.86 ms, 7,128 MiB.
- tapeflood e16: 800 cyc/s, 965.4 KiB, 24.17 ms, 2,044 MiB.
Paper (ePrint 2026/2423, 2^22): verify 11-13 ms — our 16.31 ms at 2^20
is ~1.3-1.5x the paper's absolute with growth now ~1.1x/octave-pair.

Proof byte SIZES unchanged vs rc2 by design (same dims/queries): e16
748,360 B, e18 824,960 B, e20 958,808 B (A/B head==base sizes).
