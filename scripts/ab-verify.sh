#!/usr/bin/env bash
# ab-verify.sh — same-job interleaved A/B: lagfold HEAD vs main on the SAME
# committed verify artifacts (owner: s8 verify-lagfold, supervisor-mandated
# 2026-10-25). HARDENED: every RC asserted, EVIDENCE lines, retention-checked
# worktree lifecycle, CARGO_TARGET_DIR set per side (the env-inheritance
# trap), interleaved H/B/H/B process pairs so window drift hits both sides.
# Exit nonzero on any build/verify/artifact failure.
set -u
set -o pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
H=$ROOT/target/release
WT=/tmp/ab-verify-base
B=$WT/target/release
LOGDIR=/tmp/ab-verify
mkdir -p "$LOGDIR"

fail() { echo "AB-VERIFY FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

BASE_REF="${BASE_REF:-main}"
BASE_SHA=$(git rev-parse --short=7 "$BASE_REF" 2>/dev/null) || fail "BASE_REF $BASE_REF unresolvable"
echo "A/B: HEAD=$(git rev-parse --short=7 HEAD) BASE=$BASE_REF@$BASE_SHA"

# --- worktree lifecycle (retention-checked) --------------------------------
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  git worktree remove --force "$WT" 2>&1 || git worktree prune 2>&1
  git worktree list --porcelain | grep -q "^worktree $WT$" && fail "stale $WT cannot be cleared"
fi
git worktree add "$WT" "$BASE_REF" >/dev/null 2>&1 || fail "worktree add $BASE_REF"
git worktree list --porcelain | grep -q "^worktree $WT$" || fail "worktree add rc0 but not registered"
evidence "base worktree registered ($BASE_REF@$BASE_SHA)"

# --- builds (both sides asserted) -------------------------------------------
cargo build --release --offline --locked >"$LOGDIR/build-head.log" 2>&1 || { tail -3 "$LOGDIR/build-head.log" >&2; fail "head build"; }
[ -x "$H/magnetar-verify" ] || fail "head binary missing"
evidence "head build OK"
( cd "$WT" && export CARGO_TARGET_DIR=$WT/target && cargo build --release --offline --locked >"$LOGDIR/build-base.log" 2>&1 ) || { tail -3 "$LOGDIR/build-base.log" >&2; git worktree remove --force "$WT" 2>/dev/null; fail "base build — THIS IS A REAL FAILURE, not a diff"; }
[ -x "$B/magnetar-verify" ] || { git worktree remove --force "$WT" 2>/dev/null; fail "base binary missing"; }
evidence "base build OK ($BASE_REF@$BASE_SHA)"

# --- interleaved A/B per rung -------------------------------------------------
RUNGS="fibonacci-scale/e12:benches/verify-scale/e12 fibonacci-scale/e20:benches/verify-scale/e20 stream-copy-scale/e12:benches/verify-scale/stream-copy-scale/e12 stream-copy-scale/e20:benches/verify-scale/stream-copy-scale/e20 tapeflood-scale/e16:benches/verify-scale/tapeflood-scale/e16"
REPS="${REPS:-7}"
echo "rung,side,runs_ms"
for RUNG in $RUNGS; do
  NAME="${RUNG%%:*}"; DIR="${RUNG##*:}"
  V="$ROOT/$DIR"; CYC=$((1 << ${NAME##*e}))
  for f in vk.bin proof.bin public.json; do [ -f "$V/$f" ] || fail "artifact $V/$f missing"; done
  H_TS=""; B_TS=""
  for i in $(seq 1 "$REPS"); do
    TH=$(python3 "$ROOT/scripts/peak_rss.py" "$H/magnetar-verify" --vk "$V/vk.bin" --cycles "$CYC" --proof "$V/proof.bin" --public "$V/public.json" 2>/dev/null | grep -oP '^WALL_MS \K[0-9]+') || fail "$NAME head verify run $i"
    TB=$(python3 "$ROOT/scripts/peak_rss.py" "$B/magnetar-verify" --vk "$V/vk.bin" --cycles "$CYC" --proof "$V/proof.bin" --public "$V/public.json" 2>/dev/null | grep -oP '^WALL_MS \K[0-9]+') || fail "$NAME base verify run $i"
    H_TS="$H_TS,$TH"; B_TS="$B_TS,$TB"
  done
  echo "$NAME,head,${H_TS#,}"
  echo "$NAME,base,${B_TS#,}"
  MH=$(echo "${H_TS#,}" | tr ',' '\n' | sort -n | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:a[NR/2]}')
  MB=$(echo "${B_TS#,}" | tr ',' '\n' | sort -n | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:a[NR/2]}')
  evidence "AB $NAME: head_median=${MH}ms base_median=${MB}ms ratio=$(python3 -c "print(f'{$MH/$MB:.3f}')") (interleaved ${REPS}x, cold processes, same artifacts)"
done

# --- attribution (marks) at fib e12 + e20, both sides -------------------------
ATTR="fibonacci-scale/e12:benches/verify-scale/e12 fibonacci-scale/e20:benches/verify-scale/e20"
for RUNG in $ATTR; do
  NAME="${RUNG%%:*}"; DIR="${RUNG##*:}"; V="$ROOT/$DIR"; CYC=$((1 << ${NAME##*e}))
  MAGNETAR_TIMING=1 "$H/magnetar-verify" --vk "$V/vk.bin" --cycles "$CYC" --proof "$V/proof.bin" --public "$V/public.json" > "$LOGDIR/attr-head-${NAME#*/}.log" 2>&1 || fail "$NAME head attr verify"
  echo "ATTR head ${NAME#*/}: $(grep -oP '\[mpcs-timing\] +\S+( +[0-9.]+ s)?' "$LOGDIR/attr-head-${NAME#*/}.log" | grep -E 'v_pcs |lag[0-9]+:fused|lig0' | tr '\n' ' ')"
  MAGNETAR_TIMING=1 "$B/magnetar-verify" --vk "$V/vk.bin" --cycles "$CYC" --proof "$V/proof.bin" --public "$V/public.json" > "$LOGDIR/attr-base-${NAME#*/}.log" 2>&1 || fail "$NAME base attr verify"
  echo "ATTR base ${NAME#*/}: $(grep -oP '\[mpcs-timing\] +\S+( +[0-9.]+ s)?' "$LOGDIR/attr-base-${NAME#*/}.log" | grep -E 'v_pcs |lag[0-9]+:fused|lig0' | tr '\n' ' ')"
done

# --- cleanup (retention-checked) ----------------------------------------------
git worktree remove "$WT" >"$LOGDIR/wt-rm.log" 2>&1 || git worktree remove --force "$WT" >>"$LOGDIR/wt-rm.log" 2>&1 || true
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  echo "CLEANUP_RETAINED: $WT (see $LOGDIR/wt-rm.log)" >&2
  fail "cleanup did not deregister $WT"
fi
evidence "base worktree removed and deregistered"
echo "AB-VERIFY COMPLETE (all rungs green)"
