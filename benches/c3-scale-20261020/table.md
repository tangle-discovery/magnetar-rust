# c3-scale-20261020 — paper-scale sweep (Construction 3)

Harness: `scripts/bench-scale.sh` (committed; re-run per release tag).
Guest: `verify-scale` (bench-only ALU xorshift loop; retired = 27 + 6·a for
seed word0 = a; calibrated 2026-10-20, and 6 cyc/iter matches the paper's
counted-loop note), plus sha256-merkle-path at natural size (zero seed,
T=2^15). Host: 32-core Ryzen, cgroup 16 GiB. MAGNETAR_TIMING=1 +
MAGNETAR_RSS=1; wall/RSS from getrusage (rtime.py == /usr/bin/time -v).
git: this worktree's branch at the commit holding benches/c3-scale-20261020.

## Main table (only VERIFIED rows carry proof bytes / verify times)

| point | guest | T | retired | prove wall | cyc/s padded | cyc/s retired | proof B | verify ms (med) | prove peak RSS | outcome |
|---|---|---|---|---|---|---|---|---|---|---|
| 2^12 | verify-scale | 2^12 | 3,963 | 15.7 s | 260 | 252 | 454,236 | 169 | 0.57 GiB | VERIFIED |
| 2^14 | verify-scale | 2^14 | 15,867 | 58.4 s | 281 | 272 | 486,756 | 306 | 2.01 GiB | VERIFIED |
| 2^15 | sha256-merkle-path (natural) | 2^15 | 32,651 | 145.0 s | 226 | 225 | 591,888 | 343 | 6.70 GiB | VERIFIED |
| 2^16 | verify-scale | 2^16 | 63,483 | 192.1 s | 341 | 331 | 518,980 | 504 | 7.85 GiB | VERIFIED |
| 2^18 | verify-scale | 2^18 | — | 899.1 s | — | — | — | — | 15.43 GiB | OOM-killed (SIGKILL, cgroup 16 GiB) |
| 2^20 | verify-scale | 2^20 | — | 1,512.4 s | — | — | — | — | 15.08 GiB | OOM-killed (SIGKILL, cgroup 16 GiB) |

Verify RSS: 48 MiB (2^12) -> 104 MiB (2^14) -> 320 MiB (2^16).

## Trends (completed points)

- Prove wall: x1.93 then x1.81 per doubling (sub-quadratic in T; per-cycle
  cost still falling with scale — fixed cost amortizing, but see the whale).
- Peak RSS: 0.57 -> 2.01 -> 7.85 GiB, x1.88-1.97 per doubling = linear in T.
  RSS, not wall, is the binding ceiling on this host (16 GiB cgroup).
- Verify time: 169 -> 306 -> 504 ms (x1.65-1.81 per doubling, near-linear in
  T at these scales); proof bytes 444 -> 476 -> 507 KiB (slow, near-log).

## Where the wall goes (stage marks, seconds; two timing clocks — vs:* are
sub-marks of prove_vs on the Spartan clock, not additive with it)

| stage | 2^12 | 2^14 | 2^16 | 2^18 (partial) | 2^20 (partial) |
|---|---|---|---|---|---|
| prove_vs (= vs:outer inside) | 6.2 | 17.4 | 84.9 | 438.9 | 1360.9 |
| twist_ram seq:nonempty[0]+[1] | 2.2 | 8.9 | 35.7 | 175.6 | (died here) |
| shout | 0.3 | 1.5 | 3.6 | 22.3 | — |
| pcs:commit | 0.3 | 1.8 | 5.8 | 31.9 | — |
| pcs:batch | 5.3 | 22.7 | 43.7 | (died here) | — |
| everything else | ~5.5 | ~21 | ~50 | ~60 | ~45 |

2^18 completed every stage through pcs:commit and died inside the MosaicPCS
batch (bw:r1) at 15.43 GiB. 2^20 died inside twist_ram seq:comps[0] at
15.08 GiB, after prove_vs alone consumed 1360.9 s = 90% of its 1512 s life.

## The #1 rate whale (for the next optimization worker)

**vs:outer — the Virtual Spartan outer loop (crates/mspartan, prove_vs).**
Measured: 6.2 -> 17.4 -> 84.9 -> 438.9 -> 1360.9 s across 2^12..2^20, i.e.
x2.8, x4.9, x5.2, ~x3.1 per doubling (accelerating toward quadratic-in-T;
at 2^16 it is 44% of wall, at the 2^18 death 49%, at the 2^20 death 90%).
Runner-up: twist_ram's two seq:nonempty sum-checks (x~2.0-2.2 per doubling,
20% at 2^18; also the stage where the 2^20 run OOMed — the memory whale is
the T-linear memwire/VS tables, matching the linear RSS trend).

## Honest comparison vs the paper's Tables 2 and 3 (ePrint 2026/2423)

Paper (12 M4-Max cores): proving rate 6.36-8.7M cyc/s over 2^20-2^24
(Table 3; 7.2-8.7M at 2^22; 1.9M at their 2^16 erc20 point); at 2^22:
~599 KiB proof, 13 ms verify, 6 GiB peak RSS (Table 2).

Us (32-core Ryzen, single prover process): **341 cyc/s padded / 331 retired
at 2^16 — the largest scale that completes and verifies on this host**
(real-workload point: merkle 226 cyc/s at 2^15). Gap vs the paper's 2^16
rate point: ~5,600x; vs their 2^22 headline: ~4.5 orders of magnitude.
Proof size is the closest axis (507 KiB at 2^16 vs 599 KiB at 2^22); verify
is 504 ms at 2^16 vs their 13 ms at 2^22; RSS 7.85 GiB at 2^16 already
exceeds their 6 GiB at 2^22, and RSS is what stops us at 2^18+ on this host.
Context: the (unsound, superseded) audit engine proved T=2^20 in 0.74 s at
1.4M cyc/s, 169 MiB (benches/audit-baseline*); Construction 3 — the engine
with the proven 2^-120.98 knowledge error — pays ~4,000x/cycle at 2^16 for
that soundness. The next proving-rate lever is vs:outer by measurement, not
speculation.
