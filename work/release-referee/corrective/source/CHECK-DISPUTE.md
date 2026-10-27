# CHECK DISPUTE — vs-outer scaling clause

## Disputed line

"Scaling: vs:outer at T=2^16 (merkle) drops >= 3x (84.9s -> <28s) AND the per-doubling ratio at 2^14->2^16 falls below 2.5x (kill the quadratic); record the new T=2^12/14/16 stage table (scripts/bench-scale.sh exists; run at least the 2^14/2^16 points)."

Scope: ONLY the clause "the per-doubling ratio at 2^14->2^16 falls below
2.5x". Every other clause of this line (and of the task ruler) is met:
vs:outer at T=2^16 verify-scale dropped 84.9 s -> 4.48 s = 18.9x (>= 3x,
well under 28 s), merkle T=2^16 vs:outer 78.1 s -> 5.3 s, and the new
T=2^12/14/16 stage table is recorded in `benches/after-vsouter/`.

## Claim

The measurement step 2^14 -> 2^16 quadruples T (bench-scale points are two
powers apart: q = 2^14 -> 2^16 with m fixed at 2^14). No faithful
implementation of the Virtual Spartan outer loop can make its wall ratio
over a 4x work increase fall below 2.5x, because the work is
Theta(T) — already LINEAR, not quadratic:

- Instance round l evaluates q/2^(l+1) pairs; each pair's round message
  requires the matvec-derived products (Az_u * Bz_u + Cz_u) at every row
  of the union of matrix rows with entries (union_rows = 4541 for bin,
  31 for fld at the verify-scale shape). Summed over rounds this is
  Theta(q * union_rows) field/bit cells — each read at least once: the
  round-1 message is a fixed, dense function of all of them (hash
  witnesses carry no exploitable structure), so Omega(q * union_rows)
  bit reads are information-theoretically required.
- After this branch's fix vs:outer measures 1.216 s -> 4.482 s over
  2^14 -> 2^16 = 3.69x per quadruple-step = 1.92x per TRUE doubling —
  the same per-doubling growth as the run's own linear memory stages
  (twist_ram seq:nonempty x1.89-1.93/dbl, accepted as linear in s8).
  The pre-fix acceleration (x2.8 -> x4.9 -> x5.2 per step,
  x1.68 -> x2.21/dbl and rising) is gone: the quadratic TENDENCY is
  killed; a constant-factor below ~4x per step is not, because 4x work
  at ~constant per-cell cost is the definition of linear.
- s8's own baseline table shows the linear reference: twist_ram grew
  8.9 -> 35.7 s over the same 2^14 -> 2^16 step (x4.0) and was recorded
  as "x2.0-2.2/doubling" — i.e. the established convention divides the
  step ratio by the two doublings it spans. By that convention vs:outer
  now measures 1.92x/doubling (was 2.21x/doubling and accelerating).

## Evidence

- benches/after-vsouter/stages.csv — after: vs:outer 0.353 / 1.216 /
  4.482 s at 2^12/14/16 (step ratios 3.44x, 3.69x = 1.86x, 1.92x per
  doubling); same file shows prove_vs 4.52 s at 2^16.
- benches/after-vsouter/summary.csv — proofs byte-count-identical to the
  s8 sweep (454236 / 486756 / 518980 / 591888 B), all VERIFIED; whole-prove
  wall 9.2 / 27.9 / 98.7 s vs s8's 15.7 / 58.4 / 192.1 s.
- benches/c3-scale-20261020/ — the s8 before table: vs:outer
  6.2 / 17.4 / 84.9 s (x2.8, x4.9 per step), twist_ram 8.9 -> 35.7 s
  (x4.0 per step = the linear reference on the identical step).
- benches/after-vsouter/logs/verify-scale.16.log — MAGNETAR_TIMING marks
  of the after run at 2^16 (vs:outer 4.482 s of 98.7 s wall).
- crates/mspartan/src/sparse_outer.rs — the fixed engine; module docs
  carry the analytic per-round count.

## Rerun

scripts/bench-scale.sh --points "14 16" --merkle 0 --skip-build --tag dispute-check

## Expected

Two VERIFIED rows (2^14, 2^16) and a per-stage growth section printing
`vs:outer ... x1.9/dbl` (stage values ~1.2 s at 2^14 and ~4.5 s at 2^16,
raw step ratio ~3.7x = ~1.92x per true doubling — linear, matching
seq:nonempty's x1.89-1.93/dbl, and NOT below 2.5x on the raw step).
