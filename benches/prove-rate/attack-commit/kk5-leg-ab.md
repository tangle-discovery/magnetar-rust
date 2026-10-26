# attack-commit — kk5: same-job LEG A/B (real binaries both sides)

Gate 1792936681 (beelink2, contended slice cpu/wall 2.2-6.1). Explicit
worktree binary paths on both sides (unlike the byteid invocations — see
03-audit-hardening.md finding 2). Base = c934a28 (K1-only), HEAD =
26d40c8 (K1+K2+K4+dispatch-flip engine-identical to 479d9a0).

| leg | base (K1) | HEAD | ratio |
|---|---|---|---|
| e18 open #1 | 19.63 s | 9.04 s | **2.17x** |
| e18 open #2 | 19.08 s | 13.69 s (cpu/wall 3.70 — most contended window) | 1.39x |
| e18 commit #1 | 32.81 s | 26.54 s | 1.24x |
| e18 commit #2 | 27.07 s | (not captured) | - |
| e16 commit | 10.89 / 7.42 s | 6.47 s | 1.4-1.7x |

Commitment roots IDENTICAL in every base/HEAD pair (e16
d031262e.., e18 97c84481..) — direct byte-identity evidence at engine
shape, real binaries.

Reading: the OPEN leg halves+ (K4 pruned descent). The COMMIT ratio on
this slice is compute-starved (cpu/wall ~3.5); quieter windows (kk2 run)
showed HEAD e18 commit 13.21 s — the same-job kernel A/B (kk4: extend
1.40-1.56x) is the load-bearing commit-side unit.
