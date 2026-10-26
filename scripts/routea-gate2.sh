#!/usr/bin/env bash
# routea-gate2.sh — Route A phase-2 battery (s10 route-a): byteid A/B with
# the SIGNED-OFF byte movement (proofs differ BY DESIGN; vk+public must NOT
# move) + fresh baseline capture + selfcheck + verdict-hunt tamper subset.
# HARDENED per the ledger MEASUREMENT-VALIDITY RULE: every RC asserted,
# EVIDENCE lines for every gate, exit nonzero on any failure; the A/B base
# worktree sets CARGO_TARGET_DIR per side (ENV-INHERITANCE TRAP) and uses a
# retention-checking lifecycle.
set -u
set -o pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
BASE="${ROUTEA_BASE:-112c265}"
WT=/tmp/routea-base-wt
LOGDIR="${ROUTEA_LOGDIR:-/tmp/routea-gate2}"
mkdir -p "$LOGDIR"
rm -rf /tmp/opencode/byteid /tmp/magnetar-selfcheck.* /tmp/opencode/verdict-hunt-tamper

failed=0
fail() { echo "ROUTEA-GATE2 FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

# --- RA2-S0: preconditions -------------------------------------------------
if ! git rev-parse --verify -q "$BASE^{commit}" >/dev/null; then
  fail "RA2-S0 BASE $BASE is not a valid commit"
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  echo "RA2-S0: stale worktree $WT already registered — pruning"
  git worktree remove --force "$WT" 2>&1 || git worktree prune 2>&1
  if git worktree list --porcelain | grep -q "^worktree $WT$"; then
    fail "RA2-S0 cannot clear stale worktree $WT (disk-floor safety: refusing to proceed)"
  fi
fi
evidence "RA2-S0 preconditions ok (BASE=$BASE)"

# --- RA2-S1: build HEAD ----------------------------------------------------
if cargo build --release --offline --locked >"$LOGDIR/build.log" 2>&1; then
  evidence "RA2-S1 build OK (log $LOGDIR/build.log)"
else
  rc=$?
  tail -5 "$LOGDIR/build.log" >&2
  fail "RA2-S1 build rc=$rc (log $LOGDIR/build.log)"
fi

# --- RA2-S2: byteid A/B (proofs move BY DESIGN; vk+public must NOT) --------
if ! git worktree add "$WT" "$BASE" >"$LOGDIR/wt-add.log" 2>&1; then
  fail "RA2-S2 git worktree add $WT $BASE failed (log $LOGDIR/wt-add.log)"
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  evidence "RA2-S2 base worktree registered at $WT (BASE=$BASE)"
else
  git worktree remove --force "$WT" 2>&1 || true
  fail "RA2-S2 worktree add returned 0 but $WT is not registered"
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
  fail "RA2-S2 BASE side failed rc=$base_rc (build/byteid) — THIS IS A BATTERY FAILURE, not a byteid diff (logs $LOGDIR/base-*)"
fi
if bash scripts/byteid.sh "$LOGDIR/byteid-new.sha" >"$LOGDIR/byteid-new.log" 2>&1; then
  evidence "RA2-S2 head byteid generated rc=0"
else
  rc=$?
  tail -5 "$LOGDIR/byteid-new.log" >&2
  fail "RA2-S2 HEAD byteid rc=$rc (log $LOGDIR/byteid-new.log)"
fi
rows_base=$(grep -c '^[0-9a-f]' "$LOGDIR/byteid-base.sha" || true)
rows_new=$(grep -c '^[0-9a-f]' "$LOGDIR/byteid-new.sha" || true)
echo "  byteid rows: base=$rows_base head=$rows_new"
[ "$rows_base" -ge 50 ] || fail "RA2-S2 base byteid has only $rows_base rows (<50)"
[ "$rows_base" = "$rows_new" ] || fail "RA2-S2 row-count mismatch base=$rows_base head=$rows_new"
# classify by artifact: vk must be IDENTICAL, public must be IDENTICAL,
# proof must differ on EVERY row (bytes move by design).
for cls in vk proof public; do
  case $cls in
    vk) re='\.vk\.bin$' ;;
    proof) re='\.proof\.bin$' ;;
    public) re='\.public(\.json)?$' ;;
  esac
  awk -v re="$re" '$3 ~ re {print $1" "$2}' "$LOGDIR/byteid-base.sha" > "$LOGDIR/base-$cls.txt"
  awk -v re="$re" '$3 ~ re {print $1" "$2}' "$LOGDIR/byteid-new.sha" > "$LOGDIR/new-$cls.txt"
  n_b=$(wc -l < "$LOGDIR/base-$cls.txt")
  n_n=$(wc -l < "$LOGDIR/new-$cls.txt")
  same=$(comm -12 <(sort "$LOGDIR/base-$cls.txt") <(sort "$LOGDIR/new-$cls.txt") | wc -l)
  echo "  byteid $cls rows: base=$n_b head=$n_n common=$same"
  case $cls in
    vk|public)
      [ "$n_b" = 17 ] || fail "RA2-S2 $cls rows base=$n_b (expected 17)"
      [ "$n_b" = "$n_n" ] || fail "RA2-S2 $cls row-count mismatch base=$n_b head=$n_n"
      [ "$same" = "$n_b" ] || fail "RA2-S2 $cls NOT IDENTICAL (common=$same of $n_b) — sign-off condition 2 violated (log $LOGDIR)"
      evidence "RA2-S2 $cls IDENTICAL across bases ($n_b/$n_b rows)"
      ;;
    proof)
      [ "$n_n" = 17 ] || fail "RA2-S2 proof rows head=$n_n (expected 17)"
      [ "$same" = 0 ] || fail "RA2-S2 proof rows with common hashes: $same — expected ALL to move (basis change must move every committed codeword)"
      evidence "RA2-S2 proof ALL-DIFFER ($n_n rows, 0 common) — bytes move BY DESIGN per sign-off"
      ;;
  esac
done
# fresh baseline capture (the honest regeneration: HEAD binaries end-to-end)
cp "$LOGDIR/byteid-new.sha" "$LOGDIR/byteid-routea-baseline.sha"
echo "ROUTEA-BASELINE-BEGIN"
cat "$LOGDIR/byteid-routea-baseline.sha"
echo "ROUTEA-BASELINE-END"
evidence "RA2-S2 fresh byteid baseline captured (51 rows, $LOGDIR/byteid-routea-baseline.sha)"

# --- RA2-S3: selfcheck -----------------------------------------------------
if bash scripts/selfcheck.sh >"$LOGDIR/selfcheck.log" 2>&1; then
  sc_rc=0
else
  sc_rc=$?
fi
grep -E "^=== RESULT:" "$LOGDIR/selfcheck.log" | sed 's/^/  /'
grep -E "verify time" "$LOGDIR/selfcheck.log" | sed 's/^/  /'
if [ "$sc_rc" != 0 ]; then
  grep -E "^FAIL" "$LOGDIR/selfcheck.log" | head -5 >&2
  fail "RA2-S3 selfcheck rc=$sc_rc (log $LOGDIR/selfcheck.log)"
fi
sc_pass=$(grep -oE "PASS=[0-9]+" "$LOGDIR/selfcheck.log" | tail -1 | cut -d= -f2)
sc_fail=$(grep -oE "FAIL=[0-9]+" "$LOGDIR/selfcheck.log" | tail -1 | cut -d= -f2)
[ "$sc_fail" = 0 ] || fail "RA2-S3 selfcheck FAIL=$sc_fail (log $LOGDIR/selfcheck.log)"
[ "${sc_pass:-0}" -ge 13 ] || fail "RA2-S3 selfcheck PASS=$sc_pass <13 (log $LOGDIR/selfcheck.log)"
evidence "RA2-S3 selfcheck OK PASS=$sc_pass FAIL=$sc_fail (all rejection probes intact)"

# --- RA2-S4: verdict-hunt tamper subset ------------------------------------
if python3 scripts/verdict-hunt/tamper_depth.py >"$LOGDIR/tamper.log" 2>&1; then
  td_rc=0
else
  td_rc=$?
fi
grep -E "^=== tamper depth done:" "$LOGDIR/tamper.log" | sed 's/^/  /'
grep -E "^FINDING" "$LOGDIR/tamper.log" | head -5 | sed 's/^/  /'
[ "$td_rc" = 0 ] || fail "RA2-S4 tamper_depth rc=$td_rc (log $LOGDIR/tamper.log)"
n_ok=$(grep -cE ",(ACCEPT|REJECT|USAGE|PANIC|SIGNAL|TIMEOUT|OOMKILL),[0-9.]+,OK" "$LOGDIR/tamper.log" || true)
n_find=$(grep -cE "^FINDING" "$LOGDIR/tamper.log" || true)
[ "$n_ok" -ge 40 ] || fail "RA2-S4 tamper_depth only $n_ok OK rows — truncated? (log $LOGDIR/tamper.log)"
[ "$n_find" = 0 ] || fail "RA2-S4 tamper_depth $n_find FINDINGS (log $LOGDIR/tamper.log)"
evidence "RA2-S4 verdict-hunt tamper subset OK ($n_ok cases, 0 findings)"

# --- RA2-S5: worktree cleanup, retention-checked ---------------------------
if git worktree remove "$WT" >"$LOGDIR/wt-rm.log" 2>&1; then
  rm_ok=0
else
  rm_ok=$?
  git worktree remove --force "$WT" >>"$LOGDIR/wt-rm.log" 2>&1 || true
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  echo "CLEANUP_RETAINED: worktree $WT could not be removed (see $LOGDIR/wt-rm.log) — disk-floor risk for later jobs" >&2
  fail "RA2-S5 cleanup did not deregister $WT"
fi
evidence "RA2-S5 base worktree removed and deregistered"

echo "ROUTEA-GATE2 COMPLETE: ALL GATES GREEN (S1 build, S2 byteid vk+public IDENTICAL/proofs ALL-DIFFER + fresh baseline, S3 selfcheck PASS=$sc_pass FAIL=0, S4 tamper 0 findings, S5 cleanup)"
exit 0
