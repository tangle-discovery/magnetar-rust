# attack-commit — K1 (butterfly Taylor shift) landed results

Gate 1792924416 (k1-battery, beelink2, ran at pinned c934a28; engine-identical
to 970ceca = K1 in). GATES: `scripts/byteid.sh` A/B main 15903c1 (pre-K1
worktree) vs c934a28: **BYTEID_IDENTICAL** (17 guests + 2 scale). selfcheck
RC=0. Full `cargo test` count printed 0 — the TEST BUILD failed silently
(my assert message formatted `K` with `:032x`; K has no LowerHex impl).
Fixed at ab8fce9; the k2k4 battery re-runs the suite with captured logs.

## Measurement correction (honesty note)

The "baseline" run (1792921716 @ 970ceca) ALREADY had K1 in, and c934a28 is
engine-identical — so the two runs measure the SAME binary on different
slices, NOT a pre/post-K1 A/B:

| metric | run 970ceca (cpu/wall ~3.3-4.0) | run c934a28 (cpu/wall ~4.7-6.5) |
|---|---|---|
| 1-thr extend mu17 ns/el | 359.2 | 201.4 |
| 1-thr extend mu19 ns/el | 370.9 | 326.7 |
| e18 commit wall | 35.78 s | 22.02 s |
| e18 commit CPU-s | 119.5 | 118.7 |
| e18 open wall | 19.14 s | 18.15 s |

READ: (a) run-to-run noise on shared slices is up to ~1.8x on the 1-thread
bench and ~1.6x on walls — same-binary numbers; cross-job walls are
indicative only, CPU-s are stable. (b) e18 commit CPU-s identical across
runs (~119) with cpu/wall 3.3-5.4: the PARALLEL commit saturates ~4-6
effective cores' worth of work regardless of slice headroom.

## True pre-K1 anchor

Still missing (the battery's `--exact` filter bug printed no BENCH_EXT).
A follow-up job runs `MAGNETAR_BENCH_EXT=1 cargo test -p mpcs
bench_extend_mu20_e3 -- --nocapture` + `commit-bench --extend` at main
15903c1 (pre-K1) for the real A/B (vs ab8fce9 = K1+K2+K4).
