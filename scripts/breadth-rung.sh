#!/usr/bin/env bash
# breadth-rung.sh — ONE paper-scale breadth rung, IN-BAND (owner: prove-breadth).
#
# Usage: scripts/breadth-rung.sh <guest> <point> <tag> <prove-timeout-s>
#
# Runs inside one beelink-gate request at the committed HEAD: asserts the
# build gate explicitly, runs scripts/bench-scale2.sh for the single point
# (prove + verify + CSV row), then ALWAYS cats the row, README and stage
# timing/RSS lines back into the request log (the gate worktree is ephemeral
# and the next seat's checkout unlinks untracked artifacts), and exits with
# the bench RC: 0 only when outcome=ok. OOM/timeout/verify-reject rows are
# recorded honestly by the harness and exit nonzero here (2), never papered
# over. Slice class disclosure: host/cores/cgroup/PSI at request start.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
G="${1:?guest}"; K="${2:?point}"; TAG="${3:?tag}"; TMO="${4:?prove-timeout-s}"

echo "=== breadth-rung $G e$K tag=$TAG tmo=${TMO}s"
echo "host=$(uname -sr -m) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
echo "cores=$(nproc) cgroup_mem=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo '?') psi_cpu=$(awk '{print $2}' /proc/pressure/cpu 2>/dev/null)"
free -g 2>/dev/null | sed -n '1,2p'
echo "git=$(git -C "$ROOT" rev-parse HEAD)"

echo "=== build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >/tmp/breadth-build.log 2>&1
BUILD_RC=$?
tail -4 /tmp/breadth-build.log
if [ "$BUILD_RC" -ne 0 ]; then echo "breadth-rung: BUILD FAILED rc=$BUILD_RC"; exit 1; fi

echo "=== bench-scale2 rung $G e$K (prove timeout ${TMO}s, 1 verify repeat)"
MAGNETAR_RSS=1 MAGNETAR_TIMING=1 bash "$ROOT/scripts/bench-scale2.sh" \
  --tag "$TAG" --guests "$G" --points "$K" --repeats 1 --timeout-s "$TMO" --skip-build
RC=$?
echo "=== breadth-rung: bench rc=$RC (0 only if outcome=ok)"

D="$ROOT/benches/scale/$TAG"
echo "--- summary.csv"
cat "$D/summary.csv" 2>/dev/null || echo "(no csv)"
echo "--- README (host line)"
tail -2 "$D/README.txt" 2>/dev/null
echo "--- prove.log stage marks (timing/RSS/wave)"
grep -aE 'wave-geom|c3-timing|c3-rss|PEAK_RSS_BYTES|WALL_MS|^EXIT |PROVE_START_EPOCH|PROVE_END_EPOCH|Killed|oom|panic' \
  "$D/logs/$G.$K.prove.log" 2>/dev/null | tail -120 || echo "(no prove log)"
echo "--- prove.log raw tail"
tail -25 "$D/logs/$G.$K.prove.log" 2>/dev/null
echo "--- verify0.log"
cat "$D/run/$G.$K/verify0.log" 2>/dev/null || echo "(no verify0)"
echo "--- runner status: $(cat "$D/run/$G.$K/status" 2>/dev/null || echo missing)"
echo "=== breadth-rung done rc=$RC at $(date -u +%FT%TZ)"
exit "$RC"
