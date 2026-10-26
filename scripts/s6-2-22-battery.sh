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
git worktree remove /tmp/opencode/byteid-base --force 2>/dev/null || true
git worktree add /tmp/opencode/byteid-base 15903c1 > /dev/null 2>&1 || { echo "BATTERY_STOP worktree"; exit 2; }
( cd /tmp/opencode/byteid-base && CARGO_TARGET_DIR=/tmp/opencode/byteid-base/target scripts/byteid.sh "$LOG/base.sha" > "$LOG/byteid-base.log" 2>&1 )
BRC=$?
echo "base byteid RC=$BRC lines=$(wc -l < "$LOG/base.sha" 2>/dev/null || echo 0)"
CARGO_TARGET_DIR="$ROOT/target" scripts/byteid.sh "$LOG/new.sha" > "$LOG/byteid-new.log" 2>&1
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
git worktree remove /tmp/opencode/byteid-base --force 2>/dev/null || true

echo "=== [3/4] fibonacci-scale e21 (blocking gate) ==="
scripts/bench-scale2.sh --guests fibonacci-scale --points 21 \
  --timeout-s 5400 --repeats 3 --tag s6-dietAB-e21 > "$LOG/e21.log" 2>&1
RC=$?
tail -8 "$LOG/e21.log"
echo "e21 gate RC=$RC"
cat benches/s6-dietAB-e21/summary.csv 2>/dev/null || true
[ $RC -ne 0 ] && { echo "BATTERY_STOP e21_rc=$RC"; exit 2; }

echo "=== [4/4] fibonacci-scale e22 (DETACHED launch) ==="
scripts/bench-scale2.sh --guests fibonacci-scale --points 22 \
  --detached 22 --timeout-s 14400 --repeats 3 --tag s6-dietAB-e22 \
  > "$LOG/e22-detached.log" 2>&1 &
sleep 8
tail -3 "$LOG/e22-detached.log" || true
echo "=== battery end $(date -u +%FT%TZ): e22 detached launched; adopt with: scripts/bench-scale2.sh --guests fibonacci-scale --points 22 --poll --tag s6-dietAB-e22 ==="
