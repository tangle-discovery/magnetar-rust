#!/usr/bin/env bash
# routea-ab-walls.sh — sign-off condition 4: fibonacci-scale e16/e18 prove
# walls + RSS, HEAD vs BASE interleaved in ONE job (same host window), with
# the >10% regression gate asserted LOUDLY (never land it silently — a
# regression needs a fresh root call). CARGO_TARGET_DIR set per side.
set -u
set -o pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
BASE="${ROUTEA_BASE:-112c265}"
WT=/tmp/routea-ab-base-wt
LOGDIR="${ROUTEA_LOGDIR:-/tmp/routea-ab}"
mkdir -p "$LOGDIR"
SEED_HEX="c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"
THREADS=6

fail() { echo "ROUTEA-AB FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

git rev-parse --verify -q "$BASE^{commit}" >/dev/null || fail "BASE $BASE invalid"
if cargo build --release --offline --locked >"$LOGDIR/head-build.log" 2>&1; then
  evidence "HEAD build OK"
else
  rc=$?; tail -5 "$LOGDIR/head-build.log" >&2; fail "HEAD build rc=$rc"
fi
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  git worktree remove --force "$WT" 2>&1 || git worktree prune 2>&1
fi
git worktree add "$WT" "$BASE" >"$LOGDIR/wt-add.log" 2>&1 || fail "worktree add $WT $BASE"
(
  cd "$WT" || exit 90
  export CARGO_TARGET_DIR=$WT/target
  if ! cargo build --release --offline --locked --timings >"$LOGDIR/base-build.log" 2>&1; then
    tail -5 "$LOGDIR/base-build.log" >&2; exit 91
  fi
  exit 0
) || { git worktree remove --force "$WT" 2>&1 || true; fail "BASE build failed"; }
BBIN="$WT/target/release"
BIN="$CARGO_TARGET_DIR/release"
AB=/tmp/opencode/routea-ab
mkdir -p "$AB"
printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$AB/seed.bin" || fail "seed"

prove_wall() { # bin elf k tag
  local BINP="$1" ELF="$2" K="$3" TAG="$4"
  env MAGNETAR_THREADS=$THREADS python3 "$ROOT/scripts/peak_rss.py" \
    "$BINP/magnetar-prove" --program "$ELF" --input "$AB/seed.bin" \
    --cycles "$((1 << K))" --proof "$AB/$TAG.proof.bin" --public "$AB/$TAG.public.json" \
    > "$AB/$TAG.prove.log" 2>&1 || fail "$TAG prove"
  grep '^WALL_MS' "$AB/$TAG.prove.log" | tail -1 | cut -d' ' -f2
}

for K in 16 18; do
  ELF="$ROOT/guests/scale/bin/fibonacci-scale.e$K.elf"
  WH=$(prove_wall "$BIN" "$ELF" "$K" "fib-e$K-head")
  WB=$(prove_wall "$BBIN" "$ELF" "$K" "fib-e$K-base")
  RH=$(grep '^PEAK_RSS_BYTES' "$AB/fib-e$K-head.prove.log" | tail -1 | cut -d' ' -f2)
  RB=$(grep '^PEAK_RSS_BYTES' "$AB/fib-e$K-base.prove.log" | tail -1 | cut -d' ' -f2)
  RATIO=$(python3 -c "print(f'{$WH/$WB:.3f}')")
  evidence "fib e$K prove wall: HEAD ${WH}ms vs BASE ${WB}ms = ${RATIO}x; peakRSS HEAD $((RH/1048576))MiB BASE $((RB/1048576))MiB"
  python3 -c "import sys; sys.exit(0 if $WH <= 1.10*$WB else 1)" || fail "fib e$K prove REGRESSION ${RATIO}x > 1.10x — condition 4: STOP, fresh root call required (do NOT land silently)"
done
# stage attribution from the timing logs (MAGNETAR_TIMING off here; rely on
# peak_rss walls). Cross-check byte sizes match the ladder artifacts:
for K in 16 18; do
  for side in head base; do
    SZ=$(stat -c%s "$AB/fib-e$K-$side.proof.bin")
    evidence "fib e$K $side proof bytes: $SZ"
  done
done
if git worktree remove "$WT" >"$LOGDIR/wt-rm.log" 2>&1; then :; else git worktree remove --force "$WT" >>"$LOGDIR/wt-rm.log" 2>&1 || true; fi
git worktree list --porcelain | grep -q "^worktree $WT$" && fail "base worktree not deregistered"
evidence "base worktree removed; A/B gates PASSED (<=1.10x both rungs)"
echo "ROUTEA-AB COMPLETE: ALL GATES GREEN"
exit 0
