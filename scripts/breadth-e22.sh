#!/usr/bin/env bash
# breadth-e22.sh — detached LONG rung (e22+) launcher/poller for paper-scale
# breadth (owner: prove-breadth). Usage:
#   scripts/breadth-e22.sh launch <guest> <point> <tag> [prove-timeout-s]
#   scripts/breadth-e22.sh poll   <guest> <point> <tag> [wait-s]
# The prove runs DETACHED (survives this request; the gate watchdog bounds
# requests, not detached setsid runners) with artifacts OUTSIDE the shared
# gate worktree at /home/drew/.cache/beelink-gate/breadth/<tag> — the next
# seat's checkout unlinks untracked worktree dirs but cannot reach these.
# The poll request re-runs at the SAME commit, adopts the run, waits,
# finishes the row (verify + CSV) and cats everything back in-band.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:?launch|poll}"; G="${2:?guest}"; K="${3:?point}"; TAG="${4:?tag}"
TMO="${5:-9000}"
OUTROOT="${BREADTH_OUT_ROOT:-/tmp/breadth}"
OUT="$OUTROOT/$TAG"

echo "=== breadth-e22 $MODE $G e$K tag=$TAG out=$OUT"
echo "host=$(uname -sr -m) cores=$(nproc) cgroup_mem=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
echo "git=$(git -C "$ROOT" rev-parse HEAD)"
echo "mnt_ns=$(readlink /proc/self/ns/mnt 2>/dev/null || echo ?)"
echo "markers: tmp=$(cat /tmp/breadth/.probe-launch 2>/dev/null || echo MISSING) home=$(cat /home/drew/breadth/.probe-launch 2>/dev/null || echo MISSING)"
mkdir -p "$OUT"

echo "=== build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >/tmp/e22-build.log 2>&1
BUILD_RC=$?
tail -2 /tmp/e22-build.log
if [ "$BUILD_RC" -ne 0 ]; then echo "breadth-e22: BUILD FAILED rc=$BUILD_RC"; exit 1; fi

case "$MODE" in
launch)
  MAGNETAR_RSS=1 MAGNETAR_TIMING=1 bash "$ROOT/scripts/bench-scale2.sh" \
    --tag "$TAG" --out-dir "$OUT" --guests "$G" --points "$K" \
    --detached "$K" --timeout-s "$TMO" --repeats 3 --skip-build
  RC=$?
  echo "=== breadth-e22: launch rc=$RC (prove runs detached; poll later with: scripts/breadth-e22.sh poll $G $K $TAG)"
  ls -la "$OUT/run/$G.$K" 2>/dev/null | head -5
  exit "$RC"
  ;;
poll)
  MAGNETAR_RSS=1 MAGNETAR_TIMING=1 bash "$ROOT/scripts/bench-scale2.sh" \
    --tag "$TAG" --out-dir "$OUT" --guests "$G" --points "$K" \
    --poll --wait-s "${TMO}" --repeats 3 --skip-build
  RC=$?
  ;;
*) echo "breadth-e22: unknown mode $MODE"; exit 2 ;;
esac

echo "=== breadth-e22: bench rc=$RC (0 only if outcome=ok)"
echo "--- summary.csv"; cat "$OUT/summary.csv" 2>/dev/null || echo "(no csv)"
echo "--- README (host line)"; tail -2 "$OUT/README.txt" 2>/dev/null
echo "--- prove.log stage marks"
grep -aE 'wave-geom|c3-timing|c3-rss|PEAK_RSS_BYTES|WALL_MS|^EXIT |PROVE_START_EPOCH|PROVE_END_EPOCH|Killed|oom|panic' \
  "$OUT/logs/$G.$K.prove.log" 2>/dev/null | tail -260 || echo "(no prove log)"
echo "--- prove.log raw tail"; tail -15 "$OUT/logs/$G.$K.prove.log" 2>/dev/null
echo "--- verify0.log"; cat "$OUT/run/$G.$K/verify0.log" 2>/dev/null || echo "(no verify0)"
echo "--- runner status: $(cat "$OUT/run/$G.$K/status" 2>/dev/null || echo missing)"
echo "=== breadth-e22 $MODE done rc=$RC at $(date -u +%FT%TZ)"
exit "$RC"
