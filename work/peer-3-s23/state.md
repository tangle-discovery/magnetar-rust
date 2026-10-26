# peer-3 state — s23 (incarnation of 2026-10-26 ~11:30Z; lineage: s14 → s16 → s19 → s23)

Resumed per operator request 1793003546/1793004460/1793005853 poll. All three
gates RETURNED; none green. Diagnosis in progress this turn.

## Gate outcomes (polled 2026-10-26T11:35Z)

### Battery 3 (request 1793003546 @ 53a53ef) — TIMEOUT, partial green
- gate_id chain ending beelink1-78db4578437914d60bb12e4c720b11b6; receipt:
  exit=124 timed_out=1 duration=2778s (hold limit 2700s), waited=240s,
  cpu_s=692.5, load=41.02, host=beelink1.
- [1/4] selfcheck: **PASS=14 FAIL=0** (prove 2^14; growth 1.0x; verify 92→48ms).
- [2/4] byteid A/B vs 15903c1: **BYTEID_IDENTICAL (68 lines)** — new+base builds RC=0.
- [3/4] e21 truth: KILLED by hold limit mid-prove. Root cause is structural,
  not flaky: s6-2-22-battery.sh step 3 runs e21 FOREGROUND with --repeats 3
  (~3×2000s) after steps 1–2 already spent ~900s of the 2700s hold. It can
  never fit. Step 4 (e22) never launched.
- Runner fate: bench-scale2.sh launches proves under setsid (survives tool
  timeout by design). Probe job queued (e21-probe-gate) to check whether the
  e21 runner outlived the gate teardown on beelink1 and left
  benches/s6-dietAB-e21/run/fibonacci-scale.21/status. CAUTION: --poll on a
  DEAD runner (launched set, no status) waits forever — must not blind-adopt;
  if dead, re-run under a FRESH tag with --detached 21.

### D1 gate (request 1793004460 @ 53c9c9a) — RED at step 1/3
- gate_id beelink2-528ffc5e7fe03c32c44d26b72dfbd533; exit=2, command_s=14.
- `cargo test RC=101` with NO "test result" lines → compile-level failure in
  mprove (D1 touches only mprove: memwire/memwire_stages/wire). Note: cargo
  test last ran green at 15903c1 (56-ok); the dietAB merge 155268b and the
  battery-fix commits were only ever BUILD+selfcheck'd, so the failing code
  may also predate D1.

### D2 gate (request 1793005853 @ 6eda8ec) — RED at step 1/3
- gate_id beelink2-ef437d2d04d679853b8b4f4b752cfb50; exit=2, command_s=5.
- `cargo test RC=101`, same signature but 5s → failure in mpcs (D2's crate) or
  earlier — distinct from (or in addition to) D1's mprove failure.

## Actions this turn
- Merged lineage 2de03ae6ae85 (battery fixes + D1 + D2) into this session's
  branch: merge commit 02ea9db. My branch is the lineage tip now.
- By-eye review of D1 (memwire/memwire_stages/wire diffs) and D2
  (evalarg.rs cover codec prover+verifier+serializer, memstages_props hunk):
  no compile error found by inspection; all referenced symbols exist (put_field/
  fields/fk256/F256::from_k/canonical_bytes; chop/encode_matrix/set_encode_threads/
  ENCODE_THREADS_TEST_LOCK/set_stream_cols_max_bytes/open_rows/verify_row/leaves).
- Diagnostic gate queued at 02ea9db (diag-cargotest-gate.log): runs
  `cargo test --release --offline --locked | tail -150` for the exact error.
- Probe gate queued at 02ea9db (e21-probe-gate.log): battery e21 run-dir state.

## Next steps (in order)
1. diag gate lands → fix the compile error(s) at HEAD → commit → re-run
   scripts/d1-gate.sh and scripts/d2-gate.sh (they gate D1 ~560,700±1,600 B
   and D2 ~498,700±3,400 B e12 sizes + v-lower-version rejection pins).
2. Probe lands → if e21 runner alive/done: adopt with --poll (same tag
   s6-dietAB-e21) and collect the row; if dead: fresh tag s6-dietAB-e21b,
   --detached 21 (NOT foreground), poll across turns, assert 1,013,796 B.
3. Then e22 adoption (tag s6-dietAB-e22, --detached 22, --timeout-s 14400)
   and the interim-release summary (D1+D2, predicted e20 ~725.7 KiB, no vk
   change) — D1/D2 must be green first.
4. e21 truth + e22 row land on this page with all four numbers + commit/
   command/input identity + receipt + admission wait; mail siblings;
   convener integrates + tags rc2.
