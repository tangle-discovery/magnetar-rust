# DIET#1 rung-B: interleaved prove A/B, base rc5 (d8fce12) vs DIET#1 (7fb6d3e)
# gate beelink2-585d4bb0a837b8d279d1db90dc3e8295 (e16, contended) and
# sandbox-7ed4072ea9b9e03a6c54f281b1b7ab02 (e18, quiet-class; walls within 1%).
# Isolated CARGO_TARGET_DIR per side; interleaved A,B,A,B,A,B; fixed seed
# c8b59506...af222; MAGNETAR_THREADS=6; fib scale ELF per rung.

e16 (contended slice; 6 other gates live — walls swing 42-81 s, medians only):
  A-base walls_ms: 59147 81324 45032  (median 59147)
  B-diet walls_ms: 72294 41997 56449  (median 56449)
  RSS:  A 2104991744/2104975360/2105061376 B  1684299776/1684279296/1684221952  (A~2.105GB, B~1.684GB)
  proof: A 748360 B 738076 bytes
  verify: both ACCEPT (wall tag missing pre-fix; e18 run carries it)

e18 (quiet-class):
  RUN A-base k=18 wall_ms=173980 peak_rss_bytes=3841474560 proof_bytes=824960
  RUN B-diet k=18 wall_ms=143286 peak_rss_bytes=3481554944 proof_bytes=781300
  RUN A-base k=18 wall_ms=172841 peak_rss_bytes=3841613824 proof_bytes=824960
  RUN B-diet k=18 wall_ms=141897 peak_rss_bytes=3481706496 proof_bytes=781300
  RUN A-base k=18 wall_ms=174299 peak_rss_bytes=3841519616 proof_bytes=824960
  RUN B-diet k=18 wall_ms=142630 peak_rss_bytes=3481608192 proof_bytes=781300
  MEDIAN base e18: wall_ms=173980 rss_gib=3.578 proof_kib=805.6 cyc_per_s=1,507
  MEDIAN head e18: wall_ms=142630 rss_gib=3.243 proof_kib=763.0 cyc_per_s=1,838
  SPEEDUP diet1-vs-rc5 e18: 1.220x
  VERIFY base wall_ms=101 ACCEPT; VERIFY head wall_ms=101 ACCEPT

stage tables e18 (last run per side, seconds):
  stage                A-base   B-diet   ratio
  build_vs              3.346    1.933   1.73x
  vs:outer             29.710   28.274   1.05x
  twist_regs (sum)      ~5.3     ~5.4    flat (by design)
  twist_ram  (sum)      ~8.4     ~8.3    flat (by design)
  tape S1..S7          23.75    23.48    flat (by design)
  scan/state/shift      2.83     3.02    flat
  store                 4.912    4.908   flat
  shout                11.429   11.373   flat
  pcs:build_g           5.413    3.561   1.52x
  pcs:commit           19.973    9.894   2.02x
  pcs:batch            36.206   29.511   1.23x
  pcs:ringswitch        4.203    2.198   1.91x
  pcs (open)           14.748    7.102   2.08x
  whole               ~174.0    ~142.6   1.22x

Reading (honest): the PCS-linear leg halved exactly as the diet predicts
(commit 2.02x, open 2.08x, ringswitch 1.91x — all linear in the committed
cube, which halved); batch is 1.23x (its walk mixes the halved G with the
unshrinking tape-EQM aux components); vs:outer is 1.05x (nnz/round-driven,
not width-driven at e18); every memory argument is flat by design (aux
geometry untouched). The pre-diet prediction of 1.5-1.9x whole-wall was
WRONG: it used the pre-Route-A e20 stage shares (44%+16%+15% PCS-linear);
the post-Route-A e18 mix caps a 2x volume cut at ~46% of wall at ~2x =
~1.27x ceiling. Measured 1.220x sits at 96% of that ceiling.
