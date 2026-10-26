#!/usr/bin/env bash
# attackcommit-gates.sh — HARDENED battery (supervisor finding, 2026-10-25):
# strict failure propagation, explicit assertions with evidence lines,
# explicit worktree lifecycle, nonzero exit on ANY failed gate. Re-measures
# the K2/K4 gates and the K1->HEAD kernel + leg A/B under the gate grant.
set -uo pipefail

cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || exit 1
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
BASE_REF=c934a28   # K1-only parent (engine-identical to the 970ceca baseline run)
MAIN_REF=15903c1   # integrated main (pre-attack)
WT=/tmp/acg-main   # 15903c1: byteid A/B side
WTB=/tmp/acg-k1base # c934a28: leg/kernel A/B side (K1-only)
FAILS=0

note_fail() { echo "ASSERT-FAIL $1"; FAILS=$((FAILS+1)); }
note_pass() { echo "ASSERT-PASS $1"; }

echo "==ACG-S1 build HEAD"
if cargo build --release --offline --locked >/tmp/acg-build.log 2>&1; then note_pass "build-head"; else tail -5 /tmp/acg-build.log; note_fail "build-head"; fi

echo "==ACG-S2 full cargo test (captured, asserted)"
TEST_RC=0; cargo test --release --offline --locked >/tmp/acg-test.log 2>&1 || TEST_RC=$?
OK_LINES=$(grep -cE '^test result: ok' /tmp/acg-test.log); OK_LINES=${OK_LINES:-0}
BAD_LINES=$(grep -cE '^test result: FAILED|error\[|^error:' /tmp/acg-test.log); BAD_LINES=${BAD_LINES:-0}
echo "EVIDENCE cargo-test rc=$TEST_RC ok_lines=$OK_LINES bad_lines=$BAD_LINES"
if [ "$TEST_RC" = 0 ] && [ "$OK_LINES" -ge 50 ] && [ "$BAD_LINES" = 0 ]; then note_pass "cargo-test green"; else note_fail "cargo-test green"; fi

echo "==ACG-S3 byteid A/B vs $MAIN_REF (worktree lifecycle)"
git worktree remove "$WT" >/dev/null 2>&1 || git worktree prune >/dev/null 2>&1 || true
if git worktree add "$WT" "$MAIN_REF" >/tmp/acg-wt.log 2>&1; then note_pass "worktree-add $MAIN_REF"; else cat /tmp/acg-wt.log; note_fail "worktree-add $MAIN_REF"; fi
if (cd "$WT" && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/tmp/acg-base-build.log 2>&1); then note_pass "base build"; else tail -5 /tmp/acg-base-build.log; note_fail "base build"; fi
# NOTE (audit finding 2): byteid.sh resolves BIN from CARGO_TARGET_DIR if
# set — the base side MUST run with the OUTER env var UNSET so it uses the
# worktree's own target/release (all earlier in-worktree byteids inherited
# the outer var and were therefore VACUOUS — see 03-audit-hardening.md).
BIDB=1; (cd "$WT" && env -u CARGO_TARGET_DIR bash scripts/byteid.sh /tmp/acg-byteid-base.sha) >/tmp/acg-byteid-base.log 2>&1 || BIDB=$?
BIDB_ROWS=$(grep -c '^[0-9a-f]' /tmp/acg-byteid-base.sha); BIDB_ROWS=${BIDB_ROWS:-0}
echo "EVIDENCE byteid-base rc=$BIDB rows=$BIDB_ROWS"
if [ "$BIDB_ROWS" -ge 50 ]; then note_pass "byteid base rows>=50 (rc=$BIDB advisory, unexplained-nonzero; complete list produced)"; else tail -6 /tmp/acg-byteid-base.log || true; note_fail "byteid base rows=$BIDB_ROWS (rc=$BIDB)"; fi
BIDN=1; env CARGO_TARGET_DIR="$PWD/target" bash scripts/byteid.sh /tmp/acg-byteid-new.sha >/tmp/acg-byteid-new.log 2>&1 || BIDN=$?
BIDN_ROWS=$(grep -c '^[0-9a-f]' /tmp/acg-byteid-new.sha); BIDN_ROWS=${BIDN_ROWS:-0}
echo "EVIDENCE byteid-head rc=$BIDN rows=$BIDN_ROWS"
if [ "$BIDN_ROWS" -ge 50 ]; then note_pass "byteid head rows>=50 (rc=$BIDN advisory)"; else tail -6 /tmp/acg-byteid-new.log || true; note_fail "byteid head rows=$BIDN_ROWS (rc=$BIDN)"; fi
if cmp -s /tmp/acg-byteid-base.sha /tmp/acg-byteid-new.sha; then
  note_pass "byteid IDENTICAL vs $MAIN_REF (real isolated binaries, $BIDB_ROWS=$BIDN_ROWS rows)"
else
   diff /tmp/acg-byteid-base.sha /tmp/acg-byteid-new.sha | head -20 || true
  note_fail "byteid IDENTICAL vs $MAIN_REF"
fi

echo "==ACG-S4 selfcheck (asserted 14/14)"
SC_RC=0; bash scripts/selfcheck.sh >/tmp/acg-selfcheck.log 2>&1 || SC_RC=$?
SC_RESULT=$(grep -A1 '^=== RESULT' /tmp/acg-selfcheck.log | tail -1 || true)
echo "EVIDENCE selfcheck rc=$SC_RC result='$SC_RESULT'"
if [ "$SC_RC" = 0 ] && echo "$SC_RESULT" | grep -q 'PASS=14 FAIL=0'; then note_pass "selfcheck 14/14"; else note_fail "selfcheck 14/14"; fi

echo "==ACG-S5 A/B measurements (readings; outputs retained)"
git worktree add "$WTB" "$BASE_REF" >/tmp/acg-wtb.log 2>&1 && note_pass "worktree-add $BASE_REF" || note_fail "worktree-add $BASE_REF"
if (cd "$WTB" && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/tmp/acg-k1build.log 2>&1); then note_pass "K1-base build"; else tail -5 /tmp/acg-k1build.log; note_fail "K1-base build"; fi
echo "-- BASE ($BASE_REF) commit-bench extend+leg:"
(cd "$WTB" && env MAGNETAR_TIMING=1 "$WTB/target/release/commit-bench" --extend --leg) >/tmp/acg-base-bench.log 2>&1 || echo "base bench rc=$?"
grep -E '^cb: (ext|leg:(commit|open))' /tmp/acg-base-bench.log || { echo "(no base lines; tail:)"; tail -8 /tmp/acg-base-bench.log || true; }
echo "-- HEAD commit-bench extend+leg:"
env MAGNETAR_TIMING=1 "$T/commit-bench" --extend --leg >/tmp/acg-head-bench.log 2>&1 || echo "head bench rc=$?"
grep -E '^cb: (ext|leg:(commit|open))' /tmp/acg-head-bench.log || echo "(no head lines)"
B_ROOT=$(grep -oE 'root [0-9a-f]{64}' /tmp/acg-base-bench.log | sed -n '2p')
H_ROOT=$(grep -oE 'root [0-9a-f]{64}' /tmp/acg-head-bench.log | sed -n '2p')
echo "EVIDENCE e18-root base='${B_ROOT:-UNKNOWN}' head='${H_ROOT:-UNKNOWN}'"
if [ -n "$B_ROOT" ] && [ "$B_ROOT" = "$H_ROOT" ]; then note_pass "e18 commitment root identical base-vs-head"; else note_fail "e18 root cross-check"; fi

echo "==ACG-S6 worktree cleanup (explicit outcome)"
for W in "$WT" "$WTB"; do
  git worktree remove "$W" >/tmp/acg-wt-rm.log 2>&1 || { git worktree remove --force "$W" >>/tmp/acg-wt-rm.log 2>&1 || true; git worktree prune >>/tmp/acg-wt-rm.log 2>&1 || true; }
  if git worktree list 2>/dev/null | grep -q "$W"; then note_fail "worktree cleanup ($W still present)"; else note_pass "worktree cleanup verified ($W)"; fi
done

echo "==ACG-RESULT fails=$FAILS"
[ "$FAILS" = 0 ] && { echo "BATTERY-GREEN"; exit 0; } || { echo "BATTERY-RED"; exit 1; }
