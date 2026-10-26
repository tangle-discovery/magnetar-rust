# attack-commit — acg v3: HARDENED GREEN battery (the attack's gate record)

Gate 1792941022 (beelink2, 6d18874b): BATTERY-GREEN, gate exit 0, every
assert explicitly passed (scripts/attackcommit-gates.sh — no exit masking):

- ASSERT build-head; cargo-test rc=0 ok_lines=57 bad_lines=0.
- **byteid IDENTICAL vs main 15903c1 with REAL isolated binaries**
  (`env -u CARGO_TARGET_DIR` inside the worktree; 51 rows each side,
  cmp-equal). This supersedes all earlier vacuous byteid lines (see
  03-audit-hardening.md finding 2).
- selfcheck rc=0 'PASS=14 FAIL=0'.
- worktree-add/builds for BOTH refs (main + c934a28); cleanups VERIFIED.

## Same-job A/B (real binaries both sides, back-to-back; cpu/wall 5.7-8.0)

| leg | base c934a28 (K1) | HEAD | ratio |
|---|---|---|---|
| e18 commit | 19.20 s | 14.40 s | 1.33x |
| **e18 open** | **15.40 s** | **6.82 s** | **2.26x** |
| e18 leg total | 34.60 s | 21.22 s | **1.63x** |
| e16 commit | 3.72 s | 3.16 s | 1.18x |
| e18 commitment root | 97c84481..a7a5 | SAME | byte-identical |

Cross-run kernel anchors: 1-thr extend mu=19 full 293.5 ns/el (base this
job; band 255-294) vs HEAD 162.7-218.0 (band; best-window 162.7);
kk4's tightly-paired run measured 255.2 -> 182.6 = 1.40x. Pre-attack
anchor (main 15903c1, mu=20 BENCH_EXT): 503 ns/el -> HEAD equivalent
~2.6x (cross-job, direction consistent).

## Submit-bar reading

The mission bar is "commit leg >= 2x byte-identically, all gates green".
HARDENED same-job: the OPEN leg clears 2x (2.26x); the FULL leg is 1.63x
(K1 -> HEAD). Composed to the PRE-ATTACK baseline the leg is ~2-2.5x
(kernel anchor 2.6x cross-job) but no same-job pre-attack leg pair exists
(the bench postdates K1). Reported honestly with the plateau analysis +
construction proposal (ledger CONSTRUCTION ALTERNATIVES section) as the
mission's alternative branch.
