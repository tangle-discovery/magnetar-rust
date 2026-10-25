#!/usr/bin/env bash
# verify-warm.sh — WARM in-process verify ladder (owner: s8 verify-lagfold).
# Runs magnetar-verify with MAGNETAR_VERIFY_REPEAT on ALREADY-COMMITTED
# artifacts (no proving here): run-2+ wall ms is the base-excluded COMPUTE
# the growth clause measures. Optionally also runs the lagbench
# microbenchmark for per-coset kernel attribution.
#
# Usage: scripts/verify-warm.sh [--lagbench] [shape/point ...]
#   shape/point e.g. fibonacci-scale/e20 or stream-copy-scale/e12
#   default: fibonacci-scale/e12 e16 e18 e20 (committed on main)
# Artifacts: benches/verify-scale/<shape>/e<k>/{vk.bin,proof.bin,public.json}
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT="$ROOT/benches/verify-scale"
REPS="${REPS:-7}"
QUIET="${QUIET:-25}"
QUIET_MAX_S="${QUIET_MAX_S:-1500}"
DO_LAGBENCH=0
RUNGS=()
for a in "$@"; do
  case "$a" in
    --lagbench) DO_LAGBENCH=1 ;;
    *) RUNGS+=("$a") ;;
  esac
done
if [ ${#RUNGS[@]} -eq 0 ]; then
  RUNGS=(fibonacci-scale/e12 fibonacci-scale/e16 fibonacci-scale/e18 fibonacci-scale/e20)
fi

wait_quiet() {
  local t0=$(date +%s) v
  while :; do
    v="$(awk '/^some avg10/{print int($4)}' /proc/pressure/cpu 2>/dev/null || echo 0)"
    [ "$v" -lt "$QUIET" ] && return 0
    if [ $(( $(date +%s) - t0 )) -ge "$QUIET_MAX_S" ]; then
      echo "wait_quiet($1): giving up after ${QUIET_MAX_S}s (psi=$v)" >&2; return 1
    fi
    sleep 15
  done
}

echo "=== verify-warm: build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || exit 1

echo "=== verify-warm: host probe"
grep -m1 'model name' /proc/cpuinfo || true
for f in pclmulqdq vpclmulqdq avx512f gfni; do
  if grep -qm1 "$f" /proc/cpuinfo; then echo "cpuflag $f yes"; else echo "cpuflag $f no"; fi
done
nproc; rustc --version || true; awk '/^some avg10/{print "psi", $0}' /proc/pressure/cpu 2>/dev/null || true

if [ "$DO_LAGBENCH" = 1 ]; then
  echo "=== verify-warm: lagbench kernel attribution"
  wait_quiet lagbench || true
  MAGNETAR_LAG_BENCH=1 cargo test --release --offline --locked -p mpcs lagbench -- --nocapture 2>&1 | grep -E '^LAGBENCH' || true
fi

echo "shape,point,runs_ms"
for RUNG in "${RUNGS[@]}"; do
  SHAPE="${RUNG%%/*}"; K="${RUNG##*/e}"
  D="$OUT/$SHAPE/e$K"
  for f in vk.bin proof.bin public.json; do
    [ -f "$D/$f" ] || { echo "missing $D/$f, skip" >&2; continue 2; }
  done
  wait_quiet "$RUNG" || true
  CYC=$((1 << K))
  LOG="$D/verify-warm.log"
  env -u MAGNETAR_TIMING MAGNETAR_VERIFY_REPEAT="$REPS" "$BIN/magnetar-verify" \
    --vk "$D/vk.bin" --cycles "$CYC" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$LOG" 2>&1 || { echo "$RUNG verify FAILED" >&2; tail -3 "$LOG" >&2; exit 2; }
  RUNS=$(grep -oP '\[verify-warm\] run \d+/\d+ \K[0-9.]+' "$LOG" | tr '\n' ',' | sed 's/,$//')
  echo "$SHAPE,$K,$RUNS"
  # one timing-attributed warm run for the biggest lag mark
  wait_quiet "$RUNG" || true
  MAGNETAR_TIMING=1 MAGNETAR_VERIFY_REPEAT=2 "$BIN/magnetar-verify" \
    --vk "$D/vk.bin" --cycles "$CYC" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/verify-warm-timing.log" 2>&1 || true
  awk '/run 2/{seen=1} seen && /lag[0-9]+:fused/{print; n++} n>3{exit}' "$D/verify-warm-timing.log" || true
done
echo "=== verify-warm: done"
