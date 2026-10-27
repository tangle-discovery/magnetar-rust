#!/usr/bin/env bash
# kernelparity-gates.sh — HARDENED battery for the kernel-parity tensor
# butterfly (s17, 2026-10-27): strict failure propagation, explicit
# assertions with evidence lines, per-side CARGO_TARGET_DIR isolation
# (ENV-INHERITANCE TRAP), explicit worktree lifecycle, nonzero exit on
# ANY failed gate. The whole-prove interleaved rungs run separately via
# scripts/s12-ab-interleave.sh (BASE_SHA=0c2e71d) — one rung per gate
# request (GATE LIFECYCLE FINDING: everything in-band under the watchdog).
set -uo pipefail

cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || exit 1
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
BASE_REF=0c2e71d   # rc10-class fork point (the kernel's base)
WT=/tmp/kp-base
FAILS=0

note_fail() { echo "ASSERT-FAIL $1"; FAILS=$((FAILS+1)); }
note_pass() { echo "ASSERT-PASS $1"; }

echo "==KPG-S1 build HEAD $(git rev-parse --short HEAD)"
if timeout 700 cargo build --release --offline --locked >/tmp/kp-build.log 2>&1; then note_pass "build-head"; else tail -5 /tmp/kp-build.log; note_fail "build-head"; fi

echo "==KPG-S2 full cargo test (captured, asserted)"
TEST_RC=0; cargo test --release --offline --locked >/tmp/kp-test.log 2>&1 || TEST_RC=$?
OK_LINES=$(grep -cE '^test result: ok' /tmp/kp-test.log); OK_LINES=${OK_LINES:-0}
BAD_LINES=$(grep -cE '^test result: FAILED|error\[|^error:' /tmp/kp-test.log); BAD_LINES=${BAD_LINES:-0}
echo "EVIDENCE cargo-test rc=$TEST_RC ok_lines=$OK_LINES bad_lines=$BAD_LINES"
if [ "$TEST_RC" = 0 ] && [ "$OK_LINES" -ge 57 ] && [ "$BAD_LINES" = 0 ]; then note_pass "cargo-test green (>=57 ok lines)"; else note_fail "cargo-test green"; fi

echo "==KPG-S2b kernel pins (nocapture evidence)"
PIN_RC=0; cargo test --release --offline --locked tensor_butterfly -- --nocapture >/tmp/kp-pins.log 2>&1 || PIN_RC=$?
PIN_OK=$(grep -cE '^test .*(tensor_butterfly|gt_w|mul_model).* \.\.\. ok' /tmp/kp-pins.log); PIN_OK=${PIN_OK:-0}
MULMODEL=$(grep -c '^MULMODEL' /tmp/kp-pins.log); MULMODEL=${MULMODEL:-0}
echo "EVIDENCE kernel-pins rc=$PIN_RC pin_ok_lines=$PIN_OK mulmodel_lines=$MULMODEL"
grep '^MULMODEL' /tmp/kp-pins.log || true
if [ "$PIN_RC" = 0 ] && [ "$PIN_OK" -ge 3 ] && [ "$MULMODEL" -ge 1 ]; then note_pass "kernel pins green"; else tail -20 /tmp/kp-pins.log; note_fail "kernel pins"; fi
SKS_RC=0; cargo test --release --offline --locked sks_consts_all_single_bit -- --nocapture >/tmp/kp-sks.log 2>&1 || SKS_RC=$?
echo "EVIDENCE sks-single-bit rc=$SKS_RC"
if [ "$SKS_RC" = 0 ]; then note_pass "sks single-bit (free tail regime)"; else tail -10 /tmp/kp-sks.log; note_fail "sks single-bit — tail degrades to general muls (count model adjusts)"; fi

echo "==KPG-S3 commitbench --tensorbf (same-process old-vs-new A/B, mu 16/19/20; TWO passes at different windows)"
BENCH_RC=0; "$T/commit-bench" --tensorbf --mu 16 19 20 >/tmp/kp-tensorbf.log 2>&1 || BENCH_RC=$?
TB_ROWS=$(grep -c '^cb: tensorbf:mu' /tmp/kp-tensorbf.log); TB_ROWS=${TB_ROWS:-0}
echo "EVIDENCE tensorbf pass-1 rc=$BENCH_RC rows=$TB_ROWS"
grep -E '^cb: tensorbf' /tmp/kp-tensorbf.log || true
BENCH2_RC=0; "$T/commit-bench" --tensorbf --mu 16 19 20 >/tmp/kp-tensorbf2.log 2>&1 || BENCH2_RC=$?
TB2_ROWS=$(grep -c '^cb: tensorbf:mu' /tmp/kp-tensorbf2.log); TB2_ROWS=${TB2_ROWS:-0}
echo "EVIDENCE tensorbf pass-2 rc=$BENCH2_RC rows=$TB2_ROWS"
grep -E '^cb: tensorbf:mu' /tmp/kp-tensorbf2.log || true
if [ "$BENCH_RC" = 0 ] && grep -q 'tensorbf:sanity      OK' /tmp/kp-tensorbf.log && [ "$TB_ROWS" -ge 6 ] && [ "$BENCH2_RC" = 0 ] && [ "$TB2_ROWS" -ge 6 ]; then note_pass "tensorbf A/B (sanity OK + $TB_ROWS+$TB2_ROWS shape rows over 2 passes)"; else tail -10 /tmp/kp-tensorbf.log; note_fail "tensorbf A/B"; fi

echo "==KPG-S4 selfcheck (asserted 14/14)"
SC_RC=0; bash scripts/selfcheck.sh >/tmp/kp-selfcheck.log 2>&1 || SC_RC=$?
SC_RESULT=$(grep -A1 '^=== RESULT' /tmp/kp-selfcheck.log | tail -1 || true)
echo "EVIDENCE selfcheck rc=$SC_RC result='$SC_RESULT'"
if [ "$SC_RC" = 0 ] && echo "$SC_RESULT" | grep -q 'PASS=14 FAIL=0'; then note_pass "selfcheck 14/14"; else note_fail "selfcheck 14/14"; fi

echo "==KPG-S5 byteid A/B vs $BASE_REF (isolated per-side binaries)"
git worktree remove "$WT" >/dev/null 2>&1 || git worktree prune >/dev/null 2>&1 || true
if git worktree add "$WT" "$BASE_REF" >/tmp/kp-wt.log 2>&1; then note_pass "worktree-add $BASE_REF"; else cat /tmp/kp-wt.log; note_fail "worktree-add $BASE_REF"; fi
if (cd "$WT" && CARGO_TARGET_DIR=$PWD/target timeout 700 cargo build --release --offline --locked >/tmp/kp-base-build.log 2>&1); then note_pass "base build"; else tail -5 /tmp/kp-base-build.log; note_fail "base build"; fi
# ENV-INHERITANCE TRAP: byteid.sh resolves BIN from CARGO_TARGET_DIR if set —
# the base side MUST run with the OUTER env var UNSET (s6 finding 2).
BIDB=1; (cd "$WT" && env -u CARGO_TARGET_DIR bash scripts/byteid.sh /tmp/kp-byteid-base.sha) >/tmp/kp-byteid-base.log 2>&1 || BIDB=$?
BIDB_ROWS=$(grep -c '^[0-9a-f]' /tmp/kp-byteid-base.sha); BIDB_ROWS=${BIDB_ROWS:-0}
echo "EVIDENCE byteid-base rc=$BIDB rows=$BIDB_ROWS"
if [ "$BIDB_ROWS" -ge 50 ]; then note_pass "byteid base rows>=50"; else tail -6 /tmp/kp-byteid-base.log || true; note_fail "byteid base rows=$BIDB_ROWS (rc=$BIDB)"; fi
BIDN=1; env CARGO_TARGET_DIR="$PWD/target" bash scripts/byteid.sh /tmp/kp-byteid-new.sha >/tmp/kp-byteid-new.log 2>&1 || BIDN=$?
BIDN_ROWS=$(grep -c '^[0-9a-f]' /tmp/kp-byteid-new.sha); BIDN_ROWS=${BIDN_ROWS:-0}
echo "EVIDENCE byteid-head rc=$BIDN rows=$BIDN_ROWS"
if [ "$BIDN_ROWS" -ge 50 ]; then note_pass "byteid head rows>=50"; else tail -6 /tmp/kp-byteid-new.log || true; note_fail "byteid head rows=$BIDN_ROWS (rc=$BIDN)"; fi
if [ "$BIDB_ROWS" = "$BIDN_ROWS" ] && cmp -s /tmp/kp-byteid-base.sha /tmp/kp-byteid-new.sha; then
  note_pass "byteid IDENTICAL vs $BASE_REF (real isolated binaries, $BIDN_ROWS rows)"
else
  diff /tmp/kp-byteid-base.sha /tmp/kp-byteid-new.sha | head -20 || true
  note_fail "byteid IDENTICAL vs $BASE_REF"
fi

echo "==KPG-S6 worktree cleanup (explicit outcome)"
git worktree remove "$WT" >/tmp/kp-wt-rm.log 2>&1 || { git worktree remove --force "$WT" >>/tmp/kp-wt-rm.log 2>&1 || true; git worktree prune >>/tmp/kp-wt-rm.log 2>&1 || true; }
if git worktree list 2>/dev/null | grep -q "$WT"; then note_fail "worktree cleanup ($WT still present)"; else note_pass "worktree cleanup verified"; fi

echo "==KPG-RESULT fails=$FAILS"
[ "$FAILS" = 0 ] && { echo "BATTERY-GREEN"; exit 0; } || { echo "BATTERY-RED"; exit 1; }
