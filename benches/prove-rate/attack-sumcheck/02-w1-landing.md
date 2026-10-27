# W1 (word-batched bit reads, pcs:batch) — landing status

Owner: s7 attack-sumcheck. Code: commit 86a4be8 (mosaic.rs W1 paths), battery
scripts 3b44102..; **current status: INVALIDATED-pending-remeasure for every
A/B (base-vs-head) claim; code landed; head-side gates green and scoped below.**

## What happened at the w1-battery gate (f7907cb, 2026-10-25 13:05-13:18)

- The battery printed `BYTEID_DIFFERS` — **INVALID**: the base worktree build
  failed first (RC_base_build=101, `Cargo.lock ... --locked`, the base ref was
  the moving `main` which no longer matched after cross-session merges), so
  RC_byteid_base=127 and the diff ran against a missing file. No byteid A/B
  statement is derivable from that job. (Supervisor checked finding; retained.)
- Independently-valid partials from the same job, with scope:
  - HEAD build RC=0; blockwise pin tests 3/3 ok; workspace cargo test
    56 `test result: ok` lines, 0 failures; selfcheck 14/14 PASS.
  - HEAD-side byteid harness ran RC=0 (hash list written) — but with no base
    list it proves nothing about identity.
  - HEAD e16/e18 stage walls were measured UNDER CONCURRENT LOAD (s6's
    kk2-battery overlapped 13:06-13:19 on beelink2): e18 pcs:batch 4.64-9.85 s
    and vs:outer 19.7-22.6 s across the two reads; e16 pcs:batch 6.23 s,
    vs:outer 4.48 s at the quieter read. Directional only; whole-prove CPU-s
    at e18 stable (647-659 s) across both reads.
- 13:22 retry job: byteid base at pinned ec55dbe built and ran (RC=0) — its
  hash list is on the host — but the job was TEMPFAIL-canceled (slot pressure)
  before walls; 13:31 w1-ab attempt repeated base build OK, canceled again.

## Required fixes before the next battery (supervisor, verbatim intent)

1. Failure propagation: assert every gate step explicitly; exit nonzero on
   base-build RC != 0, byteid RC != 0, empty diff, head tests/selfcheck fail.
2. Base pinned to fork-point ec55dbe (3b44102) — kept; now hard-propagated.
3. Worktree cleanup through a retention-checking lifecycle: removed-bytes
   measured (du -sb), remove outcomes explicit, absence verified.
4. REMEASURE the W1 A/B under the grant with the strict battery
   (scripts/w1-ab-strict.sh).

## Pending measurements (the only rows that can turn W1 green)

- byteid ec55dbe-vs-HEAD IDENTICAL (17 guests + 2 scale e12 rows).
- back-to-back same-job e16/e18 stage walls base vs head (quiet-gated).
- head tests + selfcheck re-asserted in the same job as the A/B.

rerun: beelink-gate -- bash scripts/w1-ab-strict.sh
