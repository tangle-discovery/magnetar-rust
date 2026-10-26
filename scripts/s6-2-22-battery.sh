#!/usr/bin/env bash
# s6-2-22-battery.sh — scale-2-22-green battery at HEAD (one admission):
#   1) selfcheck  2) byteid A/B vs the 15903c1 baseline worktree
#   3) fib e21 gate (blocking)  4) fib e22 DETACHED (adopt later with --poll)
# All proves use the harness's DEFAULT seed (input identity of the committed
# ladder rows; proof bytes must match the e21 truth 1,013,796 B).
set -u
ROOT="$(cd "$(dirname "$BASH_SOURCE[0]")/.." && pwd)"
cd "$ROOT"
LOG=/tmp/opencode/gates
mkdir -p "$LOG"
echo "=== battery start $(date -u +%FT%TZ) at $(git rev-parse HEAD) ==="

echo "=== [1/4] selfcheck ==="
MAGNETAR_TIMING=1 scripts/selfcheck.sh > "$LOG/selfcheck.log" 2>&1
RC=$?
tail -5 "$LOG/selfcheck.log"
echo "selfcheck RC=$RC"
[ $RC -ne 0 ] && { echo "BATTERY_STOP selfcheck_rc=$RC"; exit 2; }

echo "=== [2/4] byteid A/B (baseline 15903c1) ==="
# Build BOTH sides explicitly first (fix for battery 1792992884: byteid RC=2
# on both legs because byteid.sh never builds — the base worktree had a cold
# CARGO_TARGET_DIR with no binaries, and the new leg's $ROOT/target was empty
# because selfcheck built wherever the gate's CARGO_TARGET_DIR points).
# Pattern proven green by benches/prove-scale/par-ab-battery.sh (0d196a7).
cargo build --release --offline --locked > "$LOG/byteid-new-build.log" 2>&1
NBLD=$?
echo "new build RC=$NBLD (CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target})"
[ $NBLD -ne 0 ] && { tail -5 "$LOG/byteid-new-build.log"; echo "BATTERY_STOP new_build"; exit 2; }
# Worktree hygiene (fix for battery 1793000485 BATTERY_STOP worktree): battery
# 1792992884 exited at byteid_rc WITHOUT removing its worktree, leaving
# /tmp/opencode/byteid-base on beelink1; the next battery's `worktree remove`
# silently no-opped (registered by a different gate checkout) and `worktree
# add` then died on the existing path. Unique path per run + rm -rf + prune +
# an EXIT trap that always cleans up.
BASE_SHA=15903c1
WT=/tmp/opencode/byteid-base.$$
cleanup() { git worktree remove "$WT" --force 2>/dev/null || rm -rf "$WT"; }
trap cleanup EXIT
rm -rf /tmp/opencode/byteid-base 2>/dev/null || true
git worktree prune
git worktree add "$WT" "$BASE_SHA" > "$LOG/byteid-wt-add.log" 2>&1 || { echo "BATTERY_STOP worktree"; tail -5 "$LOG/byteid-wt-add.log"; exit 2; }
( cd "$WT" && CARGO_TARGET_DIR="$WT/target" cargo build --release --offline --locked ) > "$LOG/byteid-base-build.log" 2>&1
BBLD=$?
echo "base build RC=$BBLD (isolated $WT/target)"
[ $BBLD -ne 0 ] && { tail -5 "$LOG/byteid-base-build.log"; echo "BATTERY_STOP base_build"; exit 2; }
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$WT/target/release/$b" ] || { echo "BATTERY_STOP base_bin_missing $b"; exit 2; }
  [ -x "${CARGO_TARGET_DIR:-$ROOT/target}/release/$b" ] || { echo "BATTERY_STOP new_bin_missing $b"; exit 2; }
done
( cd "$WT" && CARGO_TARGET_DIR="$WT/target" scripts/byteid.sh "$LOG/base.sha" > "$LOG/byteid-base.log" 2>&1 )
BRC=$?
echo "base byteid RC=$BRC lines=$(wc -l < "$LOG/base.sha" 2>/dev/null || echo 0)"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}" scripts/byteid.sh "$LOG/new.sha" > "$LOG/byteid-new.log" 2>&1
NRC=$?
echo "new byteid RC=$NRC lines=$(wc -l < "$LOG/new.sha" 2>/dev/null || echo 0)"
if [ $BRC -ne 0 ] || [ $NRC -ne 0 ]; then echo "BATTERY_STOP byteid_rc b=$BRC n=$NRC"; exit 2; fi
if diff -q "$LOG/base.sha" "$LOG/new.sha" > /dev/null; then
  echo "BYTEID_IDENTICAL ($(wc -l < "$LOG/new.sha") lines)"
else
  echo "BATTERY_STOP BYTEID_DIFFERS"
  diff "$LOG/base.sha" "$LOG/new.sha" | head -10
  exit 2
fi
cleanup
trap - EXIT

echo "=== [3/4] fibonacci-scale e21 (blocking gate) ==="
scripts/bench-scale2.sh --guests fibonacci-scale --points 21 \
  --timeout-s 5400 --repeats 3 --tag s6-dietAB-e21 > "$LOG/e21.log" 2>&1
RC=$?
tail -8 "$LOG/e21.log"
echo "e21 gate RC=$RC"
cat benches/s6-dietAB-e21/summary.csv 2>/dev/null || true
[ $RC -ne 0 ] && { echo "BATTERY_STOP e21_rc=$RC"; exit 2; }

echo "=== [4/4] fibonacci-scale e22 (DETACHED launch) ==="
# Foreground: --detached makes the harness setsid-launch the runner and
# return at once; backgrounding the whole harness (battery 1792992884 design)
# raced the gate teardown before the runner was even launched.
scripts/bench-scale2.sh --guests fibonacci-scale --points 22 \
  --detached 22 --timeout-s 14400 --repeats 3 --tag s6-dietAB-e22 \
  > "$LOG/e22-detached.log" 2>&1
RC=$?
tail -5 "$LOG/e22-detached.log" || true
echo "e22 launch RC=$RC"
pgrep -af "magnetar-prove|runner.sh" | head -5 || true
[ $RC -ne 0 ] && { echo "BATTERY_STOP e22_launch_rc=$RC"; exit 2; }
echo "=== battery end $(date -u +%FT%TZ): e22 detached launched; adopt with: scripts/bench-scale2.sh --guests fibonacci-scale --points 22 --poll --tag s6-dietAB-e22 ==="
