# c3-scale-20261020 — extrapolation record and 2^20 decision

Rule (task, 2026-10-20): extrapolate 2^16 -> 2^18 from stage marks BEFORE
attempting larger points; if projected 2^20 wall > 2 h, record the projection
and the largest completed point instead of burning hours; kill any prove
that OOMs (>16 GiB) or exceeds 45 min.

## Basis

- Completed points (verified): 2^12 15.7 s / 0.57 GiB; 2^14 58.4 s / 2.01 GiB;
  2^16 192.1 s / 7.85 GiB. Whole-process growth: wall x1.93 then x1.81 per
  doubling; RSS x1.88 then x1.97 per doubling (linear in T).
- 2^16 -> 2^18 extrapolation (made BEFORE the 2^18 attempt): wall
  192.1 x 1.81^2 ~ 632 s (+ pcs:batch remainder -> est. 800-1100 s);
  RSS 7.85 x 1.97^2 ~ 30.5 GiB -> EXCEEDS the 16 GiB cgroup => OOM expected
  mid-pcs:batch.
- 2^18 outcome (measured): OOM-killed at 899.1 s, VmHWM 15.43 GiB, having
  finished every stage through pcs:commit and died inside the PCS batch —
  the projection held.
- 2^20 projection (two bases, after the 2^18 result):
  wall: (a) whole-process geometric x1.81-1.93 per doubling from 2^16
  => 2,070-2,660 s (0.6-0.7 h); (b) stage-wise, vs:outer accelerating
  (x2.8/x4.9/x5.2 per doubling, ~quadratic) plus seq:nonempty x2.2
  => ~3,600-5,400 s (1.0-1.5 h). Both under the 2 h rule.
  RSS: 7.85 GiB x 1.97^4 ~ 119 GiB (linear-in-T basis; the 2^18 kill at
  15.43 GiB with the cgroup at 16 GiB confirms the appetite) => impossible
  on this host by ~7.4x.
- Decision: the wall rule would allow an attempt, but the run cannot survive
  its own memory; an attempt costs ~10-25 min (it OOMs when RSS crosses the
  cgroup), so the 2^20 point was ATTEMPTED to turn the projection into a
  measured record rather than an assumed one.

## 2^20 outcome (measured, not projected)

OOM-killed (SIGKILL) at 1,512.4 s, VmHWM 15.08 GiB, inside twist_ram
seq:comps[0] — prove_vs had consumed 1,360.9 s (90% of the wall) before the
kill. The 2^20 row in summary.csv is that measured partial. Largest
completed + verified point: **2^16 (192.1 s, 341 cyc/s padded)**; real
workload: sha256-merkle-path natural 2^15 (145.0 s, 226 cyc/s).

## What would be needed at 2^20 on this engine

Peak RSS must fall ~7.4x (T-linear VS/memwire tables — stream or spill the
vs:outer working set and the twist_ram seq tables) before wall even matters;
then wall x1.81-1.93 per doubling puts 2^22 at ~1.1-2.6 h and 2^24 at
~3.5-10 h single-process — still 4+ orders of magnitude off the paper's
7.2-8.7M cyc/s at 2^22. First lever by measurement: vs:outer (see table.md).
