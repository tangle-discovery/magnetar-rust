#!/usr/bin/env bash
# verify-warm.sh — WARM in-process verify ladder (owner: s8 verify-lagfold).
# HARDENED per storage-owner finding 2026-10-25: every step asserts its RC
# and prints an EVIDENCE line; a rung whose warm log lacks the expected
# ACCEPT lines is a FAILURE; a wait_quiet give-up is flagged CONTENDED on
# the rung's evidence line (numbers still print, but cannot be read as
# quiet-host timings). Exit nonzero on any real failure.
#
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
set -o pipefail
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

fail() { echo "VERIFY-WARM FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

wait_quiet() { # returns 0 quiet, 1 gave-up (loud, non-fatal: flag the rung)
  local t0=$(date +%s) v
  while :; do
    v="$(awk '/^some avg10/{print int($4)}' /proc/pressure/cpu 2>/dev/null || echo 0)"
    [ "$v" -lt "$QUIET" ] && return 0
    if [ $(( $(date +%s) - t0 )) -ge "$QUIET_MAX_S" ]; then
      echo "wait_quiet($1): GAVE UP after ${QUIET_MAX_S}s (psi=$v)" >&2
      return 1
    fi
    sleep 15
  done
}

echo "=== verify-warm: build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || fail "build"
for b in magnetar-verify; do
  [ -x "$BIN/$b" ] || fail "missing $BIN/$b"
done
evidence "build OK"

echo "=== verify-warm: host probe"
grep -m1 'model name' /proc/cpuinfo || true
for f in pclmulqdq vpclmulqdq avx512f gfni; do
  if grep -qm1 "$f" /proc/cpuinfo; then echo "cpuflag $f yes"; else echo "cpuflag $f no"; fi
done
nproc; rustc --version || true; awk '/^some avg10/{print "psi", $0}' /proc/pressure/cpu 2>/dev/null || true

if [ "$DO_LAGBENCH" = 1 ]; then
  echo "=== verify-warm: lagbench kernel attribution"
  wait_quiet lagbench || true
  if MAGNETAR_LAG_BENCH=1 cargo test --release --offline --locked -p mpcs lagbench -- --nocapture > "$OUT/lagbench.log" 2>&1; then
    grep -E '^LAGBENCH' "$OUT/lagbench.log" || fail "lagbench ran but printed no LAGBENCH lines"
    if grep -q 'LAGBENCH mul chained' "$OUT/lagbench.log"; then
      evidence "lagbench output captured ($OUT/lagbench.log, mul line present)"
    else
      fail "lagbench log lacks the mul throughput line ($OUT/lagbench.log)"
    fi
  else
    rc=$?
    tail -5 "$OUT/lagbench.log" >&2
    fail "lagbench cargo test rc=$rc (log $OUT/lagbench.log)"
  fi
fi

echo "shape,point,runs_ms"
BADRUNGS=0
for RUNG in "${RUNGS[@]}"; do
  SHAPE="${RUNG%%/*}"; K="${RUNG##*/e}"
  # artifact dir: shape subdir (new layout) with flat fallback (s2's
  # committed fibonacci ladder lives at benches/verify-scale/e<k>/)
  D="$OUT/$SHAPE/e$K"
  if [ ! -f "$D/proof.bin" ] && [ -f "$OUT/e$K/proof.bin" ]; then
    D="$OUT/e$K"
  fi
  for f in vk.bin proof.bin public.json; do
    [ -f "$D/$f" ] || { echo "missing $D/$f — SKIPPING rung (not a failure)" >&2; continue 2; }
  done
  if wait_quiet "$RUNG"; then QFLAG="quiet"; else QFLAG="CONTENDED"; fi
  CYC=$((1 << K))
  LOG="$D/verify-warm.log"
  env -u MAGNETAR_TIMING MAGNETAR_VERIFY_REPEAT="$REPS" "$BIN/magnetar-verify" \
    --vk "$D/vk.bin" --cycles "$CYC" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$LOG" 2>&1 || { echo "$RUNG verify rc!=0" >&2; grep -E 'REJECT|error' "$LOG" | head -3 >&2; BADRUNGS=1; continue; }
  NACC=$(grep -c 'ACCEPT$' "$LOG" || true)
  NREJ=$(grep -c 'REJECT$' "$LOG" || true)
  if [ "$NACC" != "$REPS" ] || [ "$NREJ" != 0 ]; then
    echo "$RUNG: expected $REPS ACCEPT lines, got ACCEPT=$NACC REJECT=$NREJ" >&2
    BADRUNGS=1
    continue
  fi
  RUNS=$(grep -oP '\[verify-warm\] run \d+/\d+ \K[0-9.]+' "$LOG" | tr '\n' ',' | sed 's/,$//')
  echo "$SHAPE,$K,$RUNS"
  MED=$(grep -oP '\[verify-warm\] run \d+/\d+ \K[0-9.]+' "$LOG" | tail -n +2 | sort -n | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:a[NR/2]}')
  evidence "warm $SHAPE e$K [$QFLAG]: median(run2..$REPS)=${MED} ms, all $REPS runs ACCEPT ($LOG)"
  # one timing-attributed warm run for the biggest lag mark
  if wait_quiet "$RUNG-timing"; then QFLAG2="quiet"; else QFLAG2="CONTENDED"; fi
  MAGNETAR_TIMING=1 MAGNETAR_VERIFY_REPEAT=2 "$BIN/magnetar-verify" \
    --vk "$D/vk.bin" --cycles "$CYC" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/verify-warm-timing.log" 2>&1 || { echo "$RUNG timing verify rc!=0" >&2; BADRUNGS=1; continue; }
  grep -q 'ACCEPT$' "$D/verify-warm-timing.log" || { echo "$RUNG timing verify did not ACCEPT" >&2; BADRUNGS=1; continue; }
  echo "  attribution [$QFLAG2]: $(awk '/run 1\//{buf=""} /^(.*lag[0-9]+:fused|\[lag-fused\])/{buf=buf $0 " | "} END{print buf}' "$D/verify-warm-timing.log")"
done
[ "$BADRUNGS" = 0 ] || fail "one or more rungs failed (see stderr above)"
echo "=== verify-warm: done (all rungs green)"
