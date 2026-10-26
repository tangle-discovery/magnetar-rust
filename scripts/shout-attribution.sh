#!/usr/bin/env bash
# shout-attribution.sh — chunk-1 gates for the shout-log-shape path
# (owner: peer director 4, claim of record s34:q0).
#
# Phase A (pins): re-derive the byteid baseline at the CLEAN base commit
#   (VKs changed at 80acb51 vs the s13 baselines) and prove the
#   instrumentation commit byte-identical: 51/51 lines equal, else exit 1.
# Phase B (measure): stage-bench walls + per-H/per-round work attribution
#   on sha256-scale (the claim's workload) and fibonacci-scale (contrast
#   family) at e16/e17/e18, stderr captured to files.
#
# Usage: scripts/shout-attribution.sh <base-commit> <outdir> [a|b|ab]
#   a = pins A/B + cargo test gate;  b = stage attribution ladder.
#   (run from a worktree at the instrumented HEAD; builds twice on a)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BASE="${1:?base commit}"
OUT="${2:?outdir}"
PHASE="${3:-ab}"
mkdir -p "$OUT"

if [[ "$PHASE" == *a* ]]; then
# [shout-diet] unique worktree path per invocation: the box is shared by
# concurrent gates, and a fixed path collides with (or trips over a stale
# registration from) another run's phase A; prune stale registrations
# first, and let worktree add's own error reach stdout on failure.
WT=/tmp/opencode/shout-wt-clean-$$
rm -rf "$WT"
git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
git -C "$ROOT" worktree add "$WT" "$BASE" || { echo "WORKTREE FAIL"; exit 2; }

echo "== phase A: builds =="
( cd "$WT"  && cargo build --release --offline --locked -q ) || { echo "CLEAN BUILD FAIL"; exit 2; }
cargo build --release --offline --locked -q || { echo "HEAD BUILD FAIL"; exit 2; }

echo "== phase A: byteid clean@$BASE =="
( cd "$WT" && bash scripts/byteid.sh "$OUT/pins-clean.sha" ) || { echo "BYTEID CLEAN FAIL"; exit 2; }
echo "== phase A: byteid instrumented@HEAD =="
bash scripts/byteid.sh "$OUT/pins-inst.sha" || { echo "BYTEID INST FAIL"; exit 2; }

if diff -q "$OUT/pins-clean.sha" "$OUT/pins-inst.sha" >/dev/null; then
  echo "PINS: IDENTICAL $(grep -c ' ' "$OUT/pins-clean.sha") lines"
else
  echo "PINS: DIFFER"; diff "$OUT/pins-clean.sha" "$OUT/pins-inst.sha" | head; exit 1
fi

echo "== phase A: test gate =="
cargo test --release --offline --locked -q > "$OUT/test-gate.log" 2>&1
rc=$?
tail -5 "$OUT/test-gate.log"
echo "TEST GATE RC=$rc"
GATE_RC=$rc
fi

if [[ "$PHASE" == *b* ]]; then
echo "== phase B: build =="
cargo build --release --offline --locked -q || { echo "HEAD BUILD FAIL"; exit 2; }
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
for spec in "sha256-scale e16 e17 e18" "fibonacci-scale e16 e18"; do
  set -- $spec; g="$1"; shift
  for e in "$@"; do
    elf="guests/scale/bin/$g.$e.elf"
    log="${e#e}"
    echo "-- $g $e"
    MAGNETAR_SHOUT_TIME=1 MAGNETAR_SC_WORK=2 MAGNETAR_ROUND_TIMING=1 \
    MAGNETAR_THREADS=6 \
      "$BIN/magnetar-stage-bench" "$elf" "$log" \
      > "$OUT/$g-$e.out" 2> "$OUT/$g-$e.err" || echo "STAGE BENCH FAIL $g $e"
    grep -E '^(stage|build_vs|prove_vs|prove_tape|prove_shout)' "$OUT/$g-$e.out" || true
    grep -E '^\[shout-time\]' "$OUT/$g-$e.err" || true
    grep -E '^\[sc-work\] ' "$OUT/$g-$e.err" | grep -v 'sc-work-r' || true
    tail -3 "$OUT/$g-$e.err" || true
  done
done
fi
echo "== done; artifacts in $OUT =="
exit "${GATE_RC:-0}"
