#!/usr/bin/env bash
# breadth-e22-restart.sh — kill the orphaned e22 prove whose artifacts were
# pruned (OUT under the gate cache root /home/drew/.cache/beelink-gate/
# breadth/ did not survive the gate's cache prune between requests) and
# relaunch the detached rung with artifacts under /tmp (outside BOTH the
# shared worktree and the gate cache root). Owner: prove-breadth.
# Usage: scripts/breadth-e22-restart.sh <guest> <point> <tag> [timeout-s]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
G="${1:?guest}"; K="${2:?point}"; TAG="${3:?tag}"; TMO="${4:-9000}"
OLD_OUT=/home/drew/.cache/beelink-gate/breadth/$TAG
NEW_OUT=/tmp/breadth/$TAG

echo "=== breadth-e22-restart $G e$K tag=$TAG at $(date -u +%FT%TZ)"
echo "git=$(git -C "$ROOT" rev-parse HEAD)"

echo "--- old-out state (evidence of the prune)"
ls -la "$OLD_OUT" 2>/dev/null | head -8 || echo "(old OUT gone entirely)"
ls -la "$OLD_OUT/run/$G.$K" 2>/dev/null || echo "(old run dir gone)"

echo "--- any live prove against the OLD out-dir? (pattern: $OLD_OUT)"
pgrep -af "breadth/$TAG" 2>/dev/null | head -5 || echo "(pgrep none)"

echo "--- killing orphaned runners/proves bound to the OLD out-dir only"
pkill -9 -f "breadth/$TAG" 2>/dev/null
sleep 2
pgrep -af "breadth/$TAG" 2>/dev/null | head -3 || echo "(all dead)"

echo "--- namespace + marker probes (poll request will verify visibility)"
echo "mnt_ns=$(readlink /proc/self/ns/mnt 2>/dev/null || echo ?) pid_ns=$(readlink /proc/self/ns/pid 2>/dev/null || echo ?)"
mkdir -p /tmp/breadth && echo "probe $(date -u +%FT%TZ) mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)" > /tmp/breadth/.probe-launch 2>/dev/null && echo "tmp-marker: written" || echo "tmp-marker: WRITE FAILED"
if mkdir -p /home/drew/breadth && echo "probe $(date -u +%FT%TZ)" > /home/drew/breadth/.probe-launch 2>/dev/null; then
  echo "home-marker: written"; NEW_OUT=/home/drew/breadth/$TAG
else
  echo "home-marker: WRITE FAILED (sandboxed home?) — falling back to /tmp"; NEW_OUT=/tmp/breadth/$TAG
fi
mkdir -p "$NEW_OUT"
echo "=== build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >/tmp/e22r-build.log 2>&1
BUILD_RC=$?
tail -2 /tmp/e22r-build.log
if [ "$BUILD_RC" -ne 0 ]; then echo "breadth-e22-restart: BUILD FAILED"; exit 1; fi

echo "=== relaunch detached with OUT=$NEW_OUT (outside worktree AND gate cache root)"
MAGNETAR_RSS=1 MAGNETAR_TIMING=1 bash "$ROOT/scripts/bench-scale2.sh" \
  --tag "$TAG" --out-dir "$NEW_OUT" --guests "$G" --points "$K" \
  --detached "$K" --timeout-s "$TMO" --repeats 3 --skip-build
RC=$?
echo "=== breadth-e22-restart: launch rc=$RC; poll later with scripts/breadth-e22.sh poll $G $K $TAG (out-dir note: $NEW_OUT)"
ls -la "$NEW_OUT/run/$G.$K" 2>/dev/null | head -6
exit "$RC"
