#!/usr/bin/env bash
# routea-gate1.sh — Route A phase-1 battery (s10 route-a): build + pins by
# name + full cargo test. HARDENED per the ledger MEASUREMENT-VALIDITY RULE:
# every step's RC asserted, EVIDENCE lines for every gate, exit nonzero on
# any failure, no set+e, no pipe-eating tails.
set -u
set -o pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
LOGDIR="${ROUTEA_LOGDIR:-/tmp/routea-gate1}"
mkdir -p "$LOGDIR"
fail() { echo "ROUTEA-GATE1 FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

# --- RA1-S1: build ----------------------------------------------------------
if cargo build --release --offline --locked >"$LOGDIR/build.log" 2>&1; then
  evidence "RA1-S1 build OK (log $LOGDIR/build.log)"
else
  rc=$?
  tail -20 "$LOGDIR/build.log" >&2
  fail "RA1-S1 build rc=$rc (log $LOGDIR/build.log)"
fi

# --- RA1-S2: route-A pins + prior lagfold pins, by name ---------------------
PINS="tensor_basis_matches_naive_monomial tensor_encode_matches_naive_eval tensor_row_matches_encoder tensor_same_code_as_lagrange lag_tensor_identity_holds_for_rank1_rows lag_obstruction_our_rows_are_not_rank1 lag_fused_matches_naive lag_fused_matches_materialized g_closed_form_matches_materialized shift3_matches_single eval3_matches_single rs_extend_matches_naive_lagrange_eval identity_level0_row_fold_and_sum identity_paired_row_fold_levels_ge_1"
if cargo test --release --offline --locked -p mpcs tensor_ >"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs lag_ >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs matches_single >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs rs_extend_matches_naive >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs g_closed_form >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs identity_level0 >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs identity_paired >>"$LOGDIR/pins.log" 2>&1; then
  pins_rc=0
else
  pins_rc=$?
fi
grep -E "^test result:" "$LOGDIR/pins.log" | sed 's/^/  /'
[ "$pins_rc" = 0 ] || fail "RA1-S2 cargo test rc=$pins_rc (log $LOGDIR/pins.log)"
for p in $PINS; do
  if grep -qE "^test .*\b${p} \.\.\. ok$" "$LOGDIR/pins.log"; then
    evidence "RA1-S2 pin $p ok"
  else
    fail "RA1-S2 pin $p MISSING or not ok (log $LOGDIR/pins.log)"
  fi
done

# --- RA1-S3: full workspace test suite --------------------------------------
if cargo test --release --offline --locked >"$LOGDIR/full-test.log" 2>&1; then
  full_rc=0
else
  full_rc=$?
fi
ok_lines=$(grep -cE "^test result: ok" "$LOGDIR/full-test.log" || true)
bad_lines=$(grep -cE "test result: FAILED|panicked" "$LOGDIR/full-test.log" || true)
echo "  test binaries ok=$ok_lines failed-marker-lines=$bad_lines rc=$full_rc"
[ "$full_rc" = 0 ] || fail "RA1-S3 cargo test rc=$full_rc (log $LOGDIR/full-test.log)"
[ "$ok_lines" -ge 40 ] || fail "RA1-S3 only $ok_lines ok test-result lines (<40) (log $LOGDIR/full-test.log)"
[ "$bad_lines" = 0 ] || fail "RA1-S3 FAILED/panicked markers (log $LOGDIR/full-test.log)"
evidence "RA1-S3 full cargo test OK ($ok_lines test-result-ok lines, 0 failures)"

echo "ROUTEA-GATE1 COMPLETE: ALL GATES GREEN"
exit 0
