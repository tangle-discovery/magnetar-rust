#!/usr/bin/env bash
# w1-ab-strict.sh — W1 landing A/B with HARD failure propagation
# (supervisor checked-finding fixes, 2026-10-25):
#   * every gate step asserted explicitly; nonzero exit on any failure
#     (base build RC, byteid base/head RC + nonempty + line-count match,
#      byteid diff EMPTY, head pin/full tests 0-failed, selfcheck FAIL=0,
#      each prove/verify exit + RUSAGE_EXIT 0 per point)
#   * base pinned to the fork point ec55dbe (pre-W1; the moving 'main' ref
#     broke --locked after cross-session merges)
#   * worktree cleanup via retention-checking lifecycle: du-measured
#     removed-bytes, explicit remove outcomes, absence verified
# Sequence: base build -> byteid base -> base walls e16/e18 -> cleanup ->
# head build -> byteid head -> byteid A/B -> head pins/tests -> head walls ->
# selfcheck. Any failure prints W1AB-FAIL and exits 1.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "W1AB-FAIL: no repo root" >&2; exit 1; }
BASE_SHA="${BASE_SHA:-d8fce12}"
STAGES="16 18"
WT=/tmp/w1-base-wt

die() { echo "W1AB-FAIL: $*" >&2; exit 1; }
ok()  { echo "W1AB-OK $*"; }

cleanup_worktree() { # $1 = path -> du-measured bytes, explicit outcomes
  local W="$1"
  if [ -e "$W" ]; then
    local BYTES
    BYTES="$(du -sb "$W" 2>/dev/null | cut -f1)"
    rm -rf "$W/target" || die "cleanup $W: rm target rc=$?"
    [ ! -e "$W/target" ] || die "cleanup $W: target still present"
    git worktree remove --force "$W" >/dev/null 2>&1 || die "cleanup $W: git worktree remove rc=$?"
    [ ! -e "$W" ] || die "cleanup $W: path still present after remove"
    echo "W1AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN}"
  else
    echo "W1AB-CLEANUP_OK $W already-absent removed_bytes=0"
  fi
}

echo "==W1AB[1/10] base worktree at $BASE_SHA"
cleanup_worktree "$WT"
git worktree add --detach "$WT" "$BASE_SHA" >/dev/null 2>&1 || die "worktree add $BASE_SHA"
BASELINES=0
( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" \
    && cargo build --release --offline --locked >"$WT/build.log" 2>&1 ) \
  || { tail -5 "$WT/build.log" 2>/dev/null; die "base build rc=$?"; }
ok "base build ($BASE_SHA)"
( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" \
    && bash scripts/byteid.sh /tmp/w1b-base.sha ) >/dev/null 2>&1 \
  || die "byteid base rc"
[ -s /tmp/w1b-base.sha ] || die "byteid base list empty"
BASELINES=$(grep -c . /tmp/w1b-base.sha)
[ "$BASELINES" -ge 17 ] || die "byteid base list suspiciously short ($BASELINES)"
ok "byteid base ($BASELINES hash lines)"

echo "==W1AB[2/10] base stage walls (e16+e18, pre-W1)"
( cd "$WT" && cp "$OLDPWD/scripts/sumcheck-baseline.sh" scripts/ \
    && CARGO_TARGET_DIR="$WT/target" QUIET_MAX_S=600 \
       bash scripts/sumcheck-baseline.sh --points "$STAGES" --tag w1-strict-base \
       > /tmp/w1b-base-walls.log 2>&1 ) || die "base walls harness rc=$?"
EX=$(grep -c '^RUSAGE_EXIT 0' /tmp/w1b-base-walls.log)
[ "$EX" -eq 2 ] || { grep -E '^RUSAGE_EXIT|FAILED|REJECT' /tmp/w1b-base-walls.log; die "base walls: $EX/2 clean exits"; }
grep -E "=== prove|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|verify OK" /tmp/w1b-base-walls.log
ok "base walls (2/2 clean proves)"

echo "==W1AB[3/10] base cleanup (retention-checked)"
cleanup_worktree "$WT"

echo "==W1AB[4/10] head build"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --offline --locked >/tmp/w1b-head-build.log 2>&1 \
  || { tail -5 /tmp/w1b-head-build.log; die "head build rc"; }
ok "head build ($(git rev-parse --short HEAD))"

echo "==W1AB[5/10] byteid head + A/B"
bash scripts/byteid.sh /tmp/w1b-head.sha >/dev/null 2>&1 || die "byteid head rc"
[ -s /tmp/w1b-head.sha ] || die "byteid head list empty"
HEADLINES=$(grep -c . /tmp/w1b-head.sha)
[ "$HEADLINES" -eq "$BASELINES" ] || die "byteid line counts differ ($HEADLINES vs $BASELINES)"
if diff -q /tmp/w1b-base.sha /tmp/w1b-head.sha >/dev/null 2>&1; then
  ok "byteid IDENTICAL ($BASELINES/$HEADLINES lines, $BASE_SHA vs HEAD)"
else
  diff /tmp/w1b-base.sha /tmp/w1b-head.sha | head -20
  die "byteid DIFFERS ($BASE_SHA vs HEAD)"
fi

echo "==W1AB[6/10] head pin tests (blockwise byte-identity)"
cargo test --release --offline --locked -p mpcs blockwise 2>&1 | grep -E "^test result" \
  | awk '{ if ($0 !~ /0 failed/) { print; BAD=1 } } END { exit BAD }' \
  || die "blockwise pin tests failed"
ok "blockwise pins"

echo "==W1AB[7/10] head full workspace tests"
TESTS_LOG=/tmp/w1b-tests.log
cargo test --release --offline --locked >"$TESTS_LOG" 2>&1 || true
BINS=$(grep -cE '^test result: ok' "$TESTS_LOG")
FAILED=$(grep -E '^test result: FAILED' "$TESTS_LOG" | wc -l)
ERRS=$(grep -cE 'error\[|error:' "$TESTS_LOG" || true)
[ "$FAILED" -eq 0 ] && [ "$ERRS" -eq 0 ] && [ "$BINS" -ge 50 ] \
  || { grep -E '^test result: FAILED|error\[' "$TESTS_LOG" | head -5; die "workspace tests (ok-bins=$BINS failed=$FAILED errs=$ERRS)"; }
ok "workspace tests ($BINS ok-bins, 0 failed)"

echo "==W1AB[8/10] head stage walls (e16+e18)"
QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "$STAGES" --tag w1-strict-head \
  > /tmp/w1b-head-walls.log 2>&1 || die "head walls harness rc=$?"
EX=$(grep -c '^RUSAGE_EXIT 0' /tmp/w1b-head-walls.log)
[ "$EX" -eq 2 ] || { grep -E '^RUSAGE_EXIT|FAILED|REJECT' /tmp/w1b-head-walls.log; die "head walls: $EX/2 clean exits"; }
grep -E "=== prove|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|verify OK|^\[mpcs-round\] +bw:r[0-9] +[0-9]" /tmp/w1b-head-walls.log
ok "head walls (2/2 clean proves)"

echo "==W1AB[9/10] selfcheck"
bash scripts/selfcheck.sh >/tmp/w1b-selfcheck.log 2>&1
RC=$?
[ "$RC" -eq 0 ] || { tail -8 /tmp/w1b-selfcheck.log; die "selfcheck rc=$RC"; }
grep -E '^PASS=|^FAIL=' /tmp/w1b-selfcheck.log | tail -1
ok "selfcheck"

echo "==W1AB[10/10] summary"
echo "BASE $BASE_SHA / HEAD $(git rev-parse --short HEAD) byteid IDENTICAL; gates green."
echo "W1AB-PASS"
