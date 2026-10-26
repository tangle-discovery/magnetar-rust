# prove-scale plan — DIET#10+ program (reconstructed 2026-10-25)

Text-only mirror of the Knowledge pages under work/prove-scale/
(diet10-program-reconstruction.md = the analysis; beelink-baseline-and-
gate-lessons.md = the measured rows below; diet10-13-interim.md = state).

## rc1 baseline rows (gate 1792903452, contended beelink2, host_psi ~54;
## walls are contended upper bounds; RSS/proof bytes exact)

fibonacci-scale e14: prove 71,041 ms, RSS 1,124,048,896 B, proof 705,136 B,
verify_med 264 ms, retired 11,727.
fibonacci-scale e16: prove 102,802 ms, RSS 2,106,007,552 B, proof 748,360 B,
verify_med 159 ms, retired 46,057.

## LANDED 2026-10-25: DIET#10 (1bee3b6) + DIET#13 (00a3770), gates at 57233a0

Landing battery (gate 1792908018, one request, exit 0, load ~24, 1768 s):
- e18 wave A/B at dieted code: MAGNETAR_ENC_WAVE_MB=4608 (wave16) vs
  999999 (wave32) — proofs byte-identical to each other AND to the
  fa23612 baseline-worktree e18 (824,960 B, sha 6806089e3bad4005). The
  committed 823,076 B e18 ladder row is rc124-era; DIET#9 moved e18 bytes;
  rc125 truth is 824,960 B and the diets are byte-identical to it.
- scripts/byteid.sh A/B (baseline worktree vs dieted): IDENTICAL (17
  guests x vk/proof/public).
- cargo test --release --offline --locked: RC=0, 56 "test result: ok".
- scripts/selfcheck.sh: RC=0 (14/14).
- e18 (dieted): 112.4 s / 6.58 GiB / 824,960 B, wave=32x1 (old: 16x1),
  enc extend 18.8 s (gate 1792907109, load ~21).
- fresh e14/e16 at dieted HEAD (same battery): e14 30.7 s / e16 29.9 s,
  RSS 1.047/1.961 GiB, proofs 705,136/748,360 B = baseline bytes.
- The e14/e16 walls are Beelink-class numbers under varying contention;
  the rc1 baseline rows (71.0/102.8 s) ran at host_psi ~54 — treat wall
  ratios across batches as indicative; RSS and proof bytes are exact.


## Interim notes (superseded by the landing battery above)

- DIET#10 (1bee3b6): e14/e16 proofs byte-IDENTICAL to baseline; walls
  noise-dominated (those sizes materialize the top chop; the streaming
  wave only starts at e18).
- DIET#10+13 (00a3770): e18 GREEN 112.4 s / 6.58 GiB / 824,960 B with
  wave=32x1 (old code: 16x1); enc extend 18.8 s. The 824,960 vs 823,076
  byte question was RESOLVED by the landing battery: 824,960 is the
  rc125 truth (the 823,076 row is rc124-era).


## e21 wall attribution (post-DIET#9, 2341.4 s wall, committed log)

| block | s | % wall |
|---|---|---|
| pcs:commit (64-col RS extend, wave=4x1 of 16 threads) | 508.8 | 21.7% |
| lig open q0 (the SAME extend redone for 149 row queries) | ~527 | 22.5% |
| pcs:batch (mosaic blockwise sum-check) | 369.2 | 15.8% |
| vs:outer (two lockstep sparse-outer sum-checks) | 360.6 | 15.4% |
| tape tp:S1..S7 | 191.7 | 8.2% |
| shout | 93.4 | 4.0% |
| twist_ram/twist_regs subs | 97.4 | 4.1% |
| shift/store | 53.2 | 2.3% |
| build_g/ringswitch/folds | ~80 | 3.4% |
| guest_exec+build_vs+startup | ~130 | 5.5% |

PCS leg = 1497 s = 64% of wall; the two full-width RS extends = 44%.

## e21 RSS attribution (peak 13.98 GiB)

live 2.3G packed W after build_vs; +1G tape bits; +0.9G shout tables;
shift TRANSIENT +6.45 GiB (hwm 10.09 at 3.64 live); G = 4 GiB; commit
wave +2.7G (hwm 12.02); open q0 second wave -> peak 13.97.

## DIET program (all byte-identical; gates: cargo test, byteid.sh
IDENTICAL, selfcheck.sh 14/14)

- DIET#10 PCS extend parallelism: right-size es scratch 10n->6n
  (leaf-parallel path) + recursive sub-leaf decomposition (<=1.5n
  buffers/task, 16 wide). Projected e21: both extends 1032 -> ~350 s;
  commit peak RSS falls too.
- DIET#11 kill the second extend: partial-eval the 149 query rows per
  column (sub-cubes containing queried points only) instead of a full
  8n codeword eval. 527 -> <100 s. After #10.
- DIET#12 vs:outer fused twin engines: one shared z walk per round for
  both relations (round messages unchanged). 361 -> ~200-240 s.
- DIET#13 shift transient: bound the router-shift round scratch (would
  be ~13 GiB at e22 — blocks T3 regardless of wall).
- DIET#14 pcs:batch half-table reuse per block per round.
- DIET#15 tape tp:S7/S4 + shout residuals via the rc123 EQM sparse-driver
  template.

## Measurement queue (beelink-gate only; commit before each)

1. build at HEAD; 2. fib e14/e16 stage table (re-rank at rc125 code);
3. fib e18 stage/RSS profile (FIRST DELIVERABLE); 4. e20 re-baseline
(sets T1 verdict; verify-scale reuses the artifacts).

## s6 lineage (scale-2-22-green), 2026-10-26 — DIET-A+B landed, battery queued

- 20853c9 + de5882e: DIET-A staged G (ascending-block placement, sources die
  as placed; prove_pcs_staged; c3 early drops) + DIET-B chunked-coset encode
  (ChunkedExtender, 4-col groups x coset chunks, chunked virtual_rows).
  Pins: staged_g_matches_build_g_direct, chunked_extender_matches_rs_extend,
  chunked_stream_byte_identical. cargo build+test GREEN at de5882e
  (gate beelink1-09b608cf, 878 s, admission 23 s).
- ecb4061: scripts/s6-2-22-battery.sh — one admission: selfcheck, byteid A/B
  vs 15903c1 baseline worktree, fib e21 gate (expect 1,013,796 B proof),
  fib e22 DETACHED (tag s6-dietAB-e22; adopt with:
  scripts/bench-scale2.sh --guests fibonacci-scale --points 22 --poll --tag s6-dietAB-e22).
- Projection at e22: pre-PCS <= ~12.5 GiB, commit <= ~14.75 GiB, open <= ~14.5
  (all vs the 16 GiB cgroup); e21 peak should DROP vs 13.98 GiB (staged G +
  chunked commit). DIET#11 pruned-eval remains the follow-up WALL win.
- Admission waits this battery cycle (recorded separately from prove wall):
  320 s, 611 s (aborted local waiters), 23 s (green build), battery queued
  >50 min on host-PSI holds (beelink2 unreachable/disk-refused throughout).
