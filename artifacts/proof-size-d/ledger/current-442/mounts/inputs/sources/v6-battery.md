# v6 battery (ruler-v6 mirror) — results on the rc115 output-length-fixed code

kind: result
run: 2026-10-22, branch runs/magnetar-rust-20261021c/supervised-manager-62b8319e77af (v6-battery engineer, second seat); final rows + readings appended by the root after the seat hit its deadline; POST-EQM rows (rc123) appended after the redesign landed
code: main @ 43807c8 (rc115 fix 3a277f0 + gaps declaration) merged with s0's battery lineage (2de5f10..fc7536e)
rerun_command: ["bash","scripts/v6-battery.sh","--smoke"]
rerun_expect: "v6 battery verdict: 4/4 OK (1/1 output-heavy), 0 crashes"

## What this battery is

The committed mirror of the hidden ruler v6: per size class 2^12/2^14/2^16/2^18/2^20,
three real-trace RV64I shapes (ALU = fibonacci-scale, load/store = memrotate-scale,
branchy = branchy-scale) whose retired count is rvrun-reconfirmed in-bucket on the
FRESH input, then preprocess + prove --cycles 2^K + verify. NEW this run (the
disclosed crash axis): every class 2^12..2^16 additionally draws an OUTPUT-HEAVY
program (tapeflood-scale: the tape-flood xorshift LE64 stream via ECALL-3, spun
into the bucket by build-time calibration; guests/scale/src/tapeflood-scale/main.rs).

## FINAL MATRIX (root-verified from benches/v6/v6-20261022T030810Z/summary.csv)

| class | shape | retired | out B | outcome | prove s | RSS MiB | proof B | verify ms |
|---|---|---|---|---|---|---|---|---|
| 12 | alu-loop | 3,141 | 8 | ok | 10.0 | 544 | 660,092 | 82 |
| 12 | load-store | 3,495 | 8 | ok | 6.5 | 549 | 680,396 | 59 |
| 12 | branchy | 3,550 | 8 | ok | 5.6 | 550 | 721,180 | 70 |
| 12 | OUTPUT-HEAVY | 3,997 | 2,872 | ok | 13.2 | 1,393 | 905,536 | 41 |
| 14 | alu-loop | 11,727 | 8 | ok | 22.8 | 1,219 | 703,492 | 219 |
| 14 | load-store | 15,832 | 8 | ok | 24.4 | 1,217 | 703,492 | 152 |
| 14 | branchy | 15,131 | 8 | ok | 12.7 | 1,219 | 723,796 | 102 |
| 14 | OUTPUT-HEAVY | 16,055 | 8,200 | ok | 141.8 | 7,031 | 983,232 | 206 |
| 16 | alu-loop | 46,057 | 8 | ok | 42.9 | 2,229 | 746,596 | 319 |
| 16 | load-store | 63,820 | 8 | ok | 44.5 | 2,230 | 746,596 | 367 |
| 16 | branchy | 63,220 | 8 | ok | 41.6 | 2,231 | 766,900 | 302 |
| 16 | output-heavy | 64,226 | 16,392 | OOM (collision, not a ceiling) | — | 8,808 | — | — |
| 18 | alu-loop | 183,372 | 8 | ok | 172.3 | 7,622 | 823,076 | 1,149 |
| 18 | load-store | 256,804 | 8 | ok | 230.5 | 7,630 | 823,076 | 1,480 |
| 18 | branchy | 256,636 | 8 | ok | 179.2 | 7,634 | 843,380 | 2,514 |
| 20 | alu-loop | 732,652 | 8 | ok | 3,454.3 | 12,110 | 956,804 | 6,266 |
| 20 | load-store | 1,027,192 | 8 | ok | 3,419.5 | 14,137 | 956,804 | 8,557 |

## POST-EQM OUTPUT-HEAVY ROWS (rc123 redesign; gates in work/eqm-driver-consolidation-s6)

The EQM tape routing (rc123) supersedes the 16 KiB collision row and pushes
the output axis to 64 KiB — all prove+verify GREEN end-to-end:

| shape | out B | class | prove s | verify | proof B | note |
|---|---|---|---|---|---|---|
| tape-flood | 5,000 | 2^14 | 27 | 1 s | 913,588 | was 2m10s pre-redesign |
| tape-flood-16k | 16,384 | 2^16 | 162 | 0 s | 962,068 | was 13m34s pre-redesign; the matrix row above OOMed on a RAM collision, superseded here |
| tape-flood-64k | 65,536 | 2^18 | 456 | 0 s | 1,015,292 | OOMed on EVERY pre-EQM tag (the closed gap's closer) |

## The output-heavy axis (the disclosed 2^14 crash class — closed)

GREEN at 2^12 (2,872 B, lq 12) and 2^14 (8,200 B, lq 13 — the size class and
band of the hidden draw-3) in the matrix; post-EQM the axis runs green to
64 KiB@2^18 (456 s). The 2^12 draw is bounded by the ABI itself: 8 B per
ECALL-3 at a measured 11.0 retired cycles/word means 4096 B of output cannot
retire inside 2^12 cycles — 2872 B is the honest maximum in-bucket emission.

## Collision note (transparency)

The first 2^16 output-heavy row was OOM-killed at 8.81 GiB / 220 s — not a
prover ceiling: the run's own crash-hunt pass was simultaneously proving
tapeflood-scale.e14 (~7 GiB) and the battery's RAM gate samples only at
prove start, so the overlap blew the shared cgroup. The EQM rows above
supersede it. crash-hunt now skips every tapeflood-scale.* draw (commit
752b925) — the battery owns that axis.

## Root readings from the matrix

1. **The disclosed crash class is closed**: output-heavy draws at 2^12 and
   2^14 prove+verify green on fresh inputs; post-EQM the axis runs to 64 KiB.
2. **True-trace 2^20 is GREEN** for two shapes (fib 3,454 s / 11.8 GiB /
   956,804 B; memrotate 3,419 s / 13.8 GiB); with the later diets the fib
   2^21 row is green too (2,341 s / 13.98 GiB / 1,013,796 B —
   benches/scale/s14-e21).
3. **Verify time grew ~linearly** in this matrix (82 → 6,266 ms class 12→20)
   — the reading that spawned the verify wave; the landed verify diets cut
   e20 verify 6.3–10 s → ~1.1 s and manifest-scale verify to 33.9–42 ms.
4. Prove wall at 2^20+ remains the open hillclimb vs the paper's rate.

## Artifacts

- CSV: benches/v6/v6-20261022T030810Z/summary.csv (per-row seeds in CSV; logs/ per row)
- smoke: benches/v6/smoke-verify/summary.csv (4/4 OK incl. the 2872 B output-heavy draw)
- regression ELFs committed and hunted every pass: guests/bin/tape-flood.elf (5000 B),
  guests/bin/tape-flood-16k.elf (16,384 B), guests/bin/tape-flood-64k.elf (65,536 B)
