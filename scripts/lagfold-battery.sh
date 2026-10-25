#!/usr/bin/env bash
# lagfold landing battery (s8 verify-lagfold) — HARDENED per storage-owner
# finding 2026-10-25: no set+e swallow, every step's RC asserted, every gate
# prints an EVIDENCE line so the raw gate log alone proves the verdict, and
# the byteid A/B base worktree uses a retention-checking lifecycle (register
# -> verify registered -> use -> remove -> verify gone), never a suppressed
# force-remove. Exit code 0 ONLY if every gate passed.
#
# Gates: LF-S1 build; LF-S2 equivalence pins by name; LF-S3 full cargo test
# (counts quoted); LF-S4 byteid A/B vs BASE (IDENTICAL with rows; a base
# BUILD failure is a BATTERY failure, not "differs"); LF-S5 selfcheck
# (RESULT line quoted, FAIL must be 0); LF-S6 worktree cleanup verified.
set -u
set -o pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
BASE="${LAGFOLD_BASE:-8ea1b29}"
WT=/tmp/lf-base-wt
LOGDIR=/tmp/lf-battery
mkdir -p "$LOGDIR"

failed=0
fail() { echo "LAGFOLD-BATTERY FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

# --- LF-S0: preconditions -------------------------------------------------
if ! git rev-parse --verify -q "$BASE^{commit}" >/dev/null; then
  fail "LF-S0 BASE $BASE is not a valid commit"
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  echo "LF-S0: stale worktree $WT already registered — pruning"
  git worktree remove --force "$WT" 2>&1 || git worktree prune 2>&1
  if git worktree list --porcelain | grep -q "^worktree $WT$"; then
    fail "LF-S0 cannot clear stale worktree $WT (disk-floor safety: refusing to proceed)"
  fi
fi
evidence "LF-S0 preconditions ok (BASE=$BASE)"

# --- LF-S1: build ----------------------------------------------------------
if cargo build --release --offline --locked >"$LOGDIR/build.log" 2>&1; then
  evidence "LF-S1 build OK (rc=0, log $LOGDIR/build.log)"
else
  rc=$?
  tail -5 "$LOGDIR/build.log" >&2
  fail "LF-S1 build rc=$rc (log $LOGDIR/build.log)"
fi

# --- LF-S2: equivalence pins, by name --------------------------------------
# The two math pins + the three lag-kernel exactness pins + the triple-kernel
# and naive-lagrange pins must EACH appear with 'ok'.
PINS="lag_tensor_identity_holds_for_rank1_rows lag_obstruction_our_rows_are_not_rank1 lag_fused_matches_naive lag_fused_matches_materialized g_closed_form_matches_materialized shift3_matches_single eval3_matches_single rs_extend_matches_naive_lagrange_eval"
if cargo test --release --offline --locked -p mpcs lag_ >"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs matches_single >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs rs_extend_matches_naive >>"$LOGDIR/pins.log" 2>&1 \
  && cargo test --release --offline --locked -p mpcs g_closed_form >>"$LOGDIR/pins.log" 2>&1; then
  pins_rc=0
else
  pins_rc=$?
fi
grep -E "^test result:" "$LOGDIR/pins.log" | sed 's/^/  /'
[ "$pins_rc" = 0 ] || fail "LF-S2 cargo test rc=$pins_rc (log $LOGDIR/pins.log)"
for p in $PINS; do
  if grep -qE "^test .*\b${p} \.\.\. ok$" "$LOGDIR/pins.log"; then
    evidence "LF-S2 pin $p ok"
  else
    fail "LF-S2 pin $p MISSING or not ok (log $LOGDIR/pins.log)"
  fi
done

# --- LF-S3: full workspace test suite --------------------------------------
if cargo test --release --offline --locked >"$LOGDIR/full-test.log" 2>&1; then
  full_rc=0
else
  full_rc=$?
fi
ok_lines=$(grep -cE "^test result: ok" "$LOGDIR/full-test.log" || true)
bad_lines=$(grep -cE "test result: FAILED|panicked" "$LOGDIR/full-test.log" || true)
echo "  test binaries ok=$ok_lines failed-marker-lines=$bad_lines rc=$full_rc"
[ "$full_rc" = 0 ] || fail "LF-S3 cargo test rc=$full_rc (log $LOGDIR/full-test.log)"
[ "$ok_lines" -ge 40 ] || fail "LF-S3 only $ok_lines ok test-result lines (<40) — suite truncated? (log $LOGDIR/full-test.log)"
[ "$bad_lines" = 0 ] || fail "LF-S3 FAILED/panicked markers present (log $LOGDIR/full-test.log)"
evidence "LF-S3 full cargo test OK ($ok_lines test-result-ok lines, 0 failures)"

# --- LF-S4: byteid A/B ------------------------------------------------------
if ! git worktree add "$WT" "$BASE" >"$LOGDIR/wt-add.log" 2>&1; then
  fail "LF-S4 git worktree add $WT $BASE failed (log $LOGDIR/wt-add.log)"
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  evidence "LF-S4 base worktree registered at $WT (BASE=$BASE)"
else
  git worktree remove --force "$WT" 2>&1 || true
  fail "LF-S4 worktree add returned 0 but $WT is not registered"
fi
(
  cd "$WT" || exit 90
  export CARGO_TARGET_DIR=$WT/target
  if ! cargo build --release --offline --locked >"$LOGDIR/base-build.log" 2>&1; then
    tail -5 "$LOGDIR/base-build.log" >&2
    exit 91
  fi
  if ! bash scripts/byteid.sh "$LOGDIR/byteid-base.sha" >"$LOGDIR/byteid-base.log" 2>&1; then
    tail -5 "$LOGDIR/byteid-base.log" >&2
    exit 92
  fi
  exit 0
)
base_rc=$?
if [ "$base_rc" != 0 ]; then
  git worktree remove --force "$WT" 2>&1 || true
  fail "LF-S4 BASE side failed rc=$base_rc (build/byteid) — THIS IS A BATTERY FAILURE, not a byteid diff (logs $LOGDIR/base-*)"
fi
if bash scripts/byteid.sh "$LOGDIR/byteid-new.sha" >"$LOGDIR/byteid-new.log" 2>&1; then
  evidence "LF-S4 head byteid generated rc=0"
else
  rc=$?
  tail -5 "$LOGDIR/byteid-new.log" >&2
  fail "LF-S4 HEAD byteid rc=$rc (log $LOGDIR/byteid-new.log)"
fi
rows_base=$(grep -c '^[0-9a-f]' "$LOGDIR/byteid-base.sha" || true)
rows_new=$(grep -c '^[0-9a-f]' "$LOGDIR/byteid-new.sha" || true)
echo "  byteid rows: base=$rows_base head=$rows_new (lists kept at $LOGDIR/byteid-*.sha)"
[ "$rows_base" -ge 50 ] || fail "LF-S4 base byteid has only $rows_base rows (<50) — generation incomplete"
[ "$rows_base" = "$rows_new" ] || fail "LF-S4 row-count mismatch base=$rows_base head=$rows_new — compare is meaningless"
if diff -u "$LOGDIR/byteid-base.sha" "$LOGDIR/byteid-new.sha" >"$LOGDIR/byteid.diff"; then
  evidence "LF-S4 BYTEID_IDENTICAL rows=$rows_new"
else
  cat "$LOGDIR/byteid.diff" >&2
  fail "LF-S4 BYTEID_DIFFERS (full diff $LOGDIR/byteid.diff)"
fi

# --- LF-S5: selfcheck -------------------------------------------------------
if bash scripts/selfcheck.sh >"$LOGDIR/selfcheck.log" 2>&1; then
  sc_rc=0
else
  sc_rc=$?
fi
grep -E "^=== RESULT:" "$LOGDIR/selfcheck.log" | sed 's/^/  /'
if [ "$sc_rc" != 0 ]; then
  grep -E "^FAIL" "$LOGDIR/selfcheck.log" | head -5 >&2
  fail "LF-S5 selfcheck rc=$sc_rc (log $LOGDIR/selfcheck.log)"
fi
sc_pass=$(grep -oE "PASS=[0-9]+" "$LOGDIR/selfcheck.log" | tail -1 | cut -d= -f2)
sc_fail=$(grep -oE "FAIL=[0-9]+" "$LOGDIR/selfcheck.log" | tail -1 | cut -d= -f2)
[ "$sc_fail" = 0 ] || fail "LF-S5 selfcheck FAIL=$sc_fail (a FAIL=1 read as pass is the exact bug this battery exists to prevent; log $LOGDIR/selfcheck.log)"
[ "${sc_pass:-0}" -ge 13 ] || fail "LF-S5 selfcheck PASS=$sc_pass <13 (log $LOGDIR/selfcheck.log)"
evidence "LF-S5 selfcheck OK PASS=$sc_pass FAIL=$sc_fail (quoted above)"

# --- LF-S6: worktree cleanup, retention-checked -----------------------------
if git worktree remove "$WT" >"$LOGDIR/wt-rm.log" 2>&1; then
  rm_ok=0
else
  rm_ok=$?
  git worktree remove --force "$WT" >>"$LOGDIR/wt-rm.log" 2>&1 || true
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  echo "CLEANUP_RETAINED: worktree $WT could not be removed (see $LOGDIR/wt-rm.log) — disk-floor risk for later jobs" >&2
  fail "LF-S6 cleanup did not deregister $WT"
fi
evidence "LF-S6 base worktree removed and deregistered"

echo "LAGFOLD-BATTERY COMPLETE: ALL GATES GREEN (S1 build, S2 5 pins, S3 $ok_lines ok-lines, S4 byteid identical $rows_new rows, S5 selfcheck PASS=$sc_pass FAIL=0, S6 cleanup)"
exit 0
