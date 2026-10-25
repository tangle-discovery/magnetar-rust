# e20 verify attribution — code-derived cost model (pre-measurement)

Owner: verify-scale lead (runs/magnetar-rust-20261022a/supervised-manager-1ec539d08dfa).
Twin of Knowledge page work/verify-scale/attribution-analysis-1.md.
Every number below is PREDICTED, UNMEASURED (code reading at b07ba242a873
during the 2026-10-25 operator hold). Measurement queued via beelink-gate.

## Instrumentation already in the tree

`MAGNETAR_TIMING=1 magnetar-verify` prints `[c3-timing]` per-stage deltas
(v_parse, v_verify_vs, v_twist_regs, v_twist_ram, v_tape, v_scan, v_state,
v_shift, v_store, v_shout, v_assemble, v_pcs_decode, v_pcs, v_rom_open,
v_ram0_open; c3.rs:1003) and `[mpcs-timing]` sub-marks inside verify_pcs
(vpcs:layout/claims_prep/mosaic_batch/ringswitch/ligerito; lig{i}:queries,
lig{i}:absorb+merkle, lig{i}:enforced+eqfold, lig:finalrounds,
lig:lag_sum k=.., lag{i}:polys, lag{i}:fused). Attribution needs zero code.

## Verifier-side algorithmic costs (verified against source)

- mosaic_verify_batch: O(#claims x l), h folded in closed form (mosaic.rs:1307).
- check_ringswitch: lp rounds + 256x256 bit transpose (ringswitch.rs:1268).
- lig_verify: per level S=149 queries (row absorb + 1 Merkle path +
  tower::point), enforced O(S x 2^nu), terminal g closed-form;
  lag_level_sum fused-coset at k>=15 is O(2^k) K-muls over 2^(k-8) cosets,
  16-thread (evalarg.rs:769); materialized FFT below k=15.
- Stage sum-checks (twist x3/scan/tape/state/shift/store/shout):
  O(rounds x deg) replays; PubTab closed forms; the O(2^lt) loop at
  memstages.rs:1364 is the PROVER's EQM driver, not the verifier.
- verify_vs: T-independent relation rebuild; eq tables 2^log_m (log_m~14);
  6 sparse matrix MLE evals over s1/s2 nonzeros (T-independent, unmeasured
  constant); one_x + fold O(2^13).
- ROM/RAM0 openings: n<=13, <=1 partial level each, path <=10.

## Ligerito geometry (l = log_t+13, n = l-7 = log_t+6)

| point | n | dims | paths | lag |
|---|---|---|---|---|
| e12 | 18 | [(12,6)] | 15 | k=12 FFT |
| e14 | 20 | [(14,6),(11,3)] | 17,14 | k=14,11 FFT |
| e16 | 22 | [(16,6),(13,3)] | 19,16 | k=16 FUSED,13 |
| e18 | 24 | [(18,6),(15,3)] | 21,18 | k=18,15 FUSED |
| e20 | 26 | [(20,6),(15,5)] | 23,18 | k=20,15 FUSED |

## Predicted verify wall (PREDICTED, UNMEASURED)

e12 40-80 ms, e16 50-95, e18 55-105, e20 65-130 (model: Merkle+absorb
<1 ms, lag fused 5-25 ms at e20, rounds/transcript 1-3 ms, VS+openings
constant 25-70 ms). Predicted growth e12->e20: 1.4-2.0x — both the
hidden 8x clause and the 250 ms target met with margin IF the model
holds. The claimed ~1.1 s (21c rc122-era single run) is 8-17x above the
model; ranked hypotheses: loaded-host artifact, thread starvation,
unmodeled term (marks will localize), stale-era figure, single-run noise.

## Queue (beelink-gate, committed harness)

1. cargo build --release --offline --locked
2. scripts/bench-scale2.sh --tag verify-ladder-<date> --guests
   fibonacci-scale --points "12 16 18" --repeats 5  (fresh random
   SCALE_SEED_HEX; one prove at a time; artifacts -> benches/verify-scale/)
3. MAGNETAR_TIMING=1 verify per point -> timing-e<k>.txt committed here
4. e20 point: reuse prove-scale lead's artifacts (branch-visible) or one
   45-55 min own prove.
