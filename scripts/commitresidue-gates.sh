#!/usr/bin/env bash
# commitresidue-gates.sh — HARDENED battery for the commit-residue K5
# follow-ups (s20, 2026-10-27): small-block butterfly ILP (item 1),
# multi-buffer SHA-NI absorb+tree (item 2), twisted pruned multi-point
# eval on the open leg (item 3). Strict failure propagation, explicit
# assertions with evidence lines, per-side CARGO_TARGET_DIR isolation
# (ENV-INHERITANCE TRAP), explicit worktree lifecycle, nonzero exit on
# ANY failed gate. Whole-prove interleaved rungs run separately via
# scripts/s12-ab-interleave.sh (BASE_SHA=89019d7) + scripts/kp-fournumbers.sh.
set -uo pipefail

cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || exit 1
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
BASE_REF=6a3538c8   # rc13 fork point — the attack was byte-identical vs its rc12 base; rc13 RS-0 moved proofs by design between that base and the merge, so the identity base is rc13
WT=/tmp/cr-base
FAILS=0

note_fail() { echo "ASSERT-FAIL $1"; FAILS=$((FAILS+1)); }
note_pass() { echo "ASSERT-PASS $1"; }

echo "==CRG-S1 build HEAD $(git rev-parse --short HEAD)"
if timeout 700 cargo build --release --offline --locked >/tmp/cr-build.log 2>&1; then note_pass "build-head"; else tail -5 /tmp/cr-build.log; note_fail "build-head"; fi

echo "==CRG-S2 full cargo test (captured, asserted)"
TEST_RC=0; cargo test --release --offline --locked >/tmp/cr-test.log 2>&1 || TEST_RC=$?
OK_LINES=$(grep -cE '^test result: ok' /tmp/cr-test.log); OK_LINES=${OK_LINES:-0}
BAD_LINES=$(grep -cE '^test result: FAILED|error\[|^error:' /tmp/cr-test.log); BAD_LINES=${BAD_LINES:-0}
echo "EVIDENCE cargo-test rc=$TEST_RC ok_lines=$OK_LINES bad_lines=$BAD_LINES"
if [ "$TEST_RC" = 0 ] && [ "$OK_LINES" -ge 57 ] && [ "$BAD_LINES" = 0 ]; then note_pass "cargo-test green (>=57 ok lines)"; else tail -20 /tmp/cr-test.log; note_fail "cargo-test green"; fi

echo "==CRG-S2b kernel pins (nocapture evidence, every item)"
PIN_RC=0; cargo test --release --offline --locked -- --nocapture \
    tensor_bf_pass_group4 eval_positions_twisted bf_pair4 \
    compress_x2_x4 merkle_leaf_x4 merkle_node_x4 absorb_group_x4 \
    tensor_butterfly sks_consts_all_single_bit >/tmp/cr-pins.log 2>&1 || PIN_RC=$?
PIN_OK=$(grep -cE '^test .+ \.\.\. ok' /tmp/cr-pins.log); PIN_OK=${PIN_OK:-0}
echo "EVIDENCE kernel-pins rc=$PIN_RC pin_ok_lines=$PIN_OK"
if [ "$PIN_RC" = 0 ] && [ "$PIN_OK" -ge 10 ]; then note_pass "kernel pins green ($PIN_OK lines)"; else tail -25 /tmp/cr-pins.log; note_fail "kernel pins"; fi

echo "==CRG-S3 commitbench A/B sections (items 1+3 same-process; item 2 kernel rates)"
BENCH_RC=0; "$T/commit-bench" --smallbf --mu 16 19 20 >/tmp/cr-smallbf.log 2>&1 || BENCH_RC=$?
SB_ROWS=$(grep -c '^cb: smallbf:mu' /tmp/cr-smallbf.log); SB_ROWS=${SB_ROWS:-0}
echo "EVIDENCE smallbf rc=$BENCH_RC rows=$SB_ROWS"
grep -E '^cb: smallbf' /tmp/cr-smallbf.log || true
if [ "$BENCH_RC" = 0 ] && grep -q 'smallbf:sanity      OK' /tmp/cr-smallbf.log && [ "$SB_ROWS" -ge 6 ]; then note_pass "smallbf A/B (sanity OK + $SB_ROWS rows)"; else tail -10 /tmp/cr-smallbf.log; note_fail "smallbf A/B"; fi
BENCH2_RC=0; "$T/commit-bench" --twistev --mu 17 19 >/tmp/cr-twistev.log 2>&1 || BENCH2_RC=$?
TE_ROWS=$(grep -c '^cb: twistev:mu' /tmp/cr-twistev.log); TE_ROWS=${TE_ROWS:-0}
echo "EVIDENCE twistev rc=$BENCH2_RC rows=$TE_ROWS"
grep -E '^cb: twistev' /tmp/cr-twistev.log || true
if [ "$BENCH2_RC" = 0 ] && [ "$TE_ROWS" -ge 4 ]; then note_pass "twistev A/B ($TE_ROWS rows)"; else tail -10 /tmp/cr-twistev.log; note_fail "twistev A/B"; fi
BENCH3_RC=0; "$T/commit-bench" --kernels >/tmp/cr-sha.log 2>&1 || BENCH3_RC=$?
SHA_X4=$(grep -c '^cb: kern:sha256_x' /tmp/cr-sha.log); SHA_X4=${SHA_X4:-0}
echo "EVIDENCE sha-kernels rc=$BENCH3_RC xb_lines=$SHA_X4"
grep -E '^cb: kern:(sha256|merkle)' /tmp/cr-sha.log || true
if [ "$BENCH3_RC" = 0 ] && [ "$SHA_X4" -ge 2 ]; then note_pass "sha multi-buffer rates"; else tail -10 /tmp/cr-sha.log; note_fail "sha multi-buffer rates"; fi

echo "==CRG-S4 selfcheck (asserted 14/14)"
SC_RC=0; bash scripts/selfcheck.sh >/tmp/cr-selfcheck.log 2>&1 || SC_RC=$?
SC_RESULT=$(grep -A1 '^=== RESULT' /tmp/cr-selfcheck.log | tail -1 || true)
echo "EVIDENCE selfcheck rc=$SC_RC result='$SC_RESULT'"
if [ "$SC_RC" = 0 ] && echo "$SC_RESULT" | grep -q 'PASS=14 FAIL=0'; then note_pass "selfcheck 14/14"; else note_fail "selfcheck 14/14"; fi

echo "==CRG-S5 byteid A/B vs $BASE_REF (isolated per-side binaries)"
git worktree remove "$WT" >/dev/null 2>&1 || git worktree prune >/dev/null 2>&1 || true
if git worktree add "$WT" "$BASE_REF" >/tmp/cr-wt.log 2>&1; then note_pass "worktree-add $BASE_REF"; else cat /tmp/cr-wt.log; note_fail "worktree-add $BASE_REF"; fi
if (cd "$WT" && CARGO_TARGET_DIR=$PWD/target timeout 700 cargo build --release --offline --locked >/tmp/cr-base-build.log 2>&1); then note_pass "base build"; else tail -5 /tmp/cr-base-build.log; note_fail "base build"; fi
# ENV-INHERITANCE TRAP: byteid.sh resolves BIN from CARGO_TARGET_DIR if set —
# the base side MUST run with the OUTER env var UNSET (s6 finding 2).
BIDB=1; (cd "$WT" && env -u CARGO_TARGET_DIR bash scripts/byteid.sh /tmp/cr-byteid-base.sha) >/tmp/cr-byteid-base.log 2>&1 || BIDB=$?
BIDB_ROWS=$(grep -c '^[0-9a-f]' /tmp/cr-byteid-base.sha); BIDB_ROWS=${BIDB_ROWS:-0}
echo "EVIDENCE byteid-base rc=$BIDB rows=$BIDB_ROWS"
if [ "$BIDB_ROWS" -ge 50 ]; then note_pass "byteid base rows>=50"; else tail -6 /tmp/cr-byteid-base.log || true; note_fail "byteid base rows=$BIDB_ROWS (rc=$BIDB)"; fi
BIDN=1; env CARGO_TARGET_DIR="$PWD/target" bash scripts/byteid.sh /tmp/cr-byteid-new.sha >/tmp/cr-byteid-new.log 2>&1 || BIDN=$?
BIDN_ROWS=$(grep -c '^[0-9a-f]' /tmp/cr-byteid-new.sha); BIDN_ROWS=${BIDN_ROWS:-0}
echo "EVIDENCE byteid-head rc=$BIDN rows=$BIDN_ROWS"
if [ "$BIDN_ROWS" -ge 50 ]; then note_pass "byteid head rows>=50"; else tail -6 /tmp/cr-byteid-new.log || true; note_fail "byteid head rows=$BIDN_ROWS (rc=$BIDN)"; fi
if [ "$BIDB_ROWS" = "$BIDN_ROWS" ] && cmp -s /tmp/cr-byteid-base.sha /tmp/cr-byteid-new.sha; then
  note_pass "byteid IDENTICAL vs $BASE_REF (real isolated binaries, $BIDN_ROWS rows)"
else
  diff /tmp/cr-byteid-base.sha /tmp/cr-byteid-new.sha | head -20 || true
  note_fail "byteid IDENTICAL vs $BASE_REF"
fi

echo "==CRG-S6 worktree cleanup (explicit outcome)"
git worktree remove "$WT" >/tmp/cr-wt-rm.log 2>&1 || { git worktree remove --force "$WT" >>/tmp/cr-wt-rm.log 2>&1 || true; git worktree prune >>/tmp/cr-wt-rm.log 2>&1 || true; }
if git worktree list 2>/dev/null | grep -q "$WT"; then note_fail "worktree cleanup ($WT still present)"; else note_pass "worktree cleanup verified"; fi

echo "==CRG-RESULT fails=$FAILS"
[ "$FAILS" = 0 ] && { echo "BATTERY-GREEN"; exit 0; } || { echo "BATTERY-RED"; exit 1; }
