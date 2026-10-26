#!/usr/bin/env bash
# routea-gate3a.sh — Route A phase-3a (s10 route-a): prove the FRESH warm
# ladder artifacts on HEAD (route-A tensor encoder) for three shapes, cold
# verify each (accept + timing attribution), capture the four numbers
# (prove wall s, peak RSS, proof bytes, verify wall ms), then the SIGN-OFF
# prove-wall A/B: fibonacci-scale e16/e18 HEAD vs BASE interleaved, with
# the >10% regression gate asserted LOUDLY (condition 4: never land a
# >10% prove regression silently — it needs a fresh root call).
# Artifacts are emitted as a base64 tar on stdout (ROUTEA-ARTIFACTS
# framing) for committing to the branch. HARDENED per the ledger rule.
set -u
set -o pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
BASE="${ROUTEA_BASE:-112c265}"
WT=/tmp/routea3-base-wt
LOGDIR="${ROUTEA_LOGDIR:-/tmp/routea-gate3a}"
mkdir -p "$LOGDIR"
SEED_HEX="c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"
THREADS=6

fail() { echo "ROUTEA-GATE3A FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

# --- RA3A-S0/S1: build HEAD -------------------------------------------------
if ! git rev-parse --verify -q "$BASE^{commit}" >/dev/null; then
  fail "RA3A-S0 BASE $BASE is not a valid commit"
fi
if cargo build --release --offline --locked >"$LOGDIR/build.log" 2>&1; then
  evidence "RA3A-S1 build OK"
else
  rc=$?
  tail -5 "$LOGDIR/build.log" >&2
  fail "RA3A-S1 build rc=$rc"
fi
BIN="$CARGO_TARGET_DIR/release"

# --- RA3A-S2: prove the ladder rungs ----------------------------------------
RUNGS="fibonacci-scale:12 fibonacci-scale:16 fibonacci-scale:18 fibonacci-scale:20 stream-copy-scale:12 stream-copy-scale:20 tapeflood-scale:12 tapeflood-scale:14 tapeflood-scale:16"
W=/tmp/opencode/routea-ladder
mkdir -p "$W"
printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64 and all(c in "0123456789abcdef" for c in h), "bad seed hex"; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$W/seed.bin" || fail "seed write"
for RUNG in $RUNGS; do
  G="${RUNG%%:*}"; K="${RUNG##*:}"
  ELF="$ROOT/guests/scale/bin/$G.e$K.elf"
  [ -f "$ELF" ] || fail "RA3A-S2 missing ELF $ELF"
  D="$ROOT/benches/verify-scale/$G/e$K"
  mkdir -p "$D"
  cp "$W/seed.bin" "$D/seed.bin"
  env MAGNETAR_THREADS=$THREADS "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" > "$D/preprocess.log" 2>&1 || fail "$G e$K preprocess (log $D/preprocess.log)"
  env MAGNETAR_THREADS=$THREADS MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || fail "$G e$K prove (log $D/prove.log)"
  P_RSS=$(grep '^PEAK_RSS_BYTES' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  P_WALL=$(grep '^WALL_MS' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  P_BYTES=$(stat -c%s "$D/proof.bin")
  CYCLES=$((1 << K))
  RATE=$(python3 -c "print(f'{$CYCLES*1000.0/$P_WALL:,.0f}')")
  env MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" "$BIN/magnetar-verify" --vk "$D/vk.bin" \
    --cycles "$CYCLES" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/verify-timing.log" 2>&1 || fail "$G e$K verify (log $D/verify-timing.log)"
  grep -q 'ACCEPT' "$D/verify-timing.log" || fail "$G e$K verify did not ACCEPT (log $D/verify-timing.log)"
  V_WALL=$(grep '^WALL_MS' "$D/verify-timing.log" | tail -1 | cut -d' ' -f2)
  evidence "RA3A-S2 $G e$K: prove ${P_WALL}ms (${RATE} cyc/s) peakRSS $((P_RSS/1048576))MiB proof ${P_BYTES}B verify-cold ${V_WALL}ms ACCEPT"
done

# --- RA3A-S3: prove-wall A/B fib e16/e18, interleaved HEAD/BASE -------------
if git worktree list --porcelain | grep -q "^worktree $WT$"; then
  git worktree remove --force "$WT" 2>&1 || git worktree prune 2>&1
fi
git worktree add "$WT" "$BASE" >"$LOGDIR/wt-add.log" 2>&1 || fail "RA3A-S3 worktree add $WT $BASE"
(
  cd "$WT" || exit 90
  export CARGO_TARGET_DIR=$WT/target
  cargo build --release --offline --locked >"$LOGDIR/base-build.log" 2>&1 || { tail -5 "$LOGDIR/base-build.log" >&2; exit 91; }
  exit 0
) || { git worktree remove --force "$WT" 2>&1 || true; fail "RA3A-S3 base build failed"; }
BBIN="$WT/target/release"
AB=/tmp/opencode/routea-ab
mkdir -p "$AB"
cp "$W/seed.bin" "$AB/seed.bin"
prove_wall() { # side bin elf k tag -> prints WALL_MS
  local BINP="$1" ELF="$2" K="$3" TAG="$4"
  env MAGNETAR_THREADS=$THREADS python3 "$ROOT/scripts/peak_rss.py" \
    "$BINP/magnetar-prove" --program "$ELF" --input "$AB/seed.bin" \
    --cycles "$((1 << K))" --proof "$AB/$TAG.proof.bin" --public "$AB/$TAG.public.json" \
    > "$AB/$TAG.prove.log" 2>&1 || fail "RA3A-S3 $TAG prove"
  grep '^WALL_MS' "$AB/$TAG.prove.log" | tail -1 | cut -d' ' -f2
}
for K in 16 18; do
  ELF="$ROOT/guests/scale/bin/fibonacci-scale.e$K.elf"
  WH=$(prove_wall "$BIN" "$ELF" "$K" "fib-e$K-head")
  WB=$(prove_wall "$BBIN" "$ELF" "$K" "fib-e$K-base")
  RH=$(grep '^PEAK_RSS_BYTES' "$AB/fib-e$K-head.prove.log" | tail -1 | cut -d' ' -f2)
  RB=$(grep '^PEAK_RSS_BYTES' "$AB/fib-e$K-base.prove.log" | tail -1 | cut -d' ' -f2)
  RATIO=$(python3 -c "print(f'{$WH/$WB:.3f}')")
  evidence "RA3A-S3 fib e$K prove wall: HEAD ${WH}ms vs BASE ${WB}ms = ${RATIO}x; RSS HEAD $((RH/1048576))MiB BASE $((RB/1048576))MiB"
  python3 -c "import sys; sys.exit(0 if $WH <= 1.10*$WB else 1)" || fail "RA3A-S3 fib e$K prove REGRESSION ${RATIO}x > 1.10x — sign-off condition 4: STOP, fresh root call required"
done
if git worktree remove "$WT" >"$LOGDIR/wt-rm.log" 2>&1; then :; else git worktree remove --force "$WT" >>"$LOGDIR/wt-rm.log" 2>&1 || true; fi
git worktree list --porcelain | grep -q "^worktree $WT$" && fail "RA3A-S3 base worktree not deregistered"
evidence "RA3A-S3 prove-wall A/B gate PASSED (<=1.10x both rungs); base worktree removed"

# --- RA3A-S4: emit artifacts -------------------------------------------------
TARFILE=$(mktemp /tmp/routea-tar.XXXXXX.tar.gz)
( cd "$ROOT" && tar czf "$TARFILE" benches/verify-scale/fibonacci-scale benches/verify-scale/stream-copy-scale benches/verify-scale/tapeflood-scale ) || { rm -f "$TARFILE"; fail "RA3A-S4 tar"; }
SZ=$(stat -c%s "$TARFILE")
[ "$SZ" -gt 1000000 ] || { rm -f "$TARFILE"; fail "RA3A-S4 artifacts tar only $SZ bytes — proves missing"; }
echo "ROUTEA-ARTIFACTS-BEGIN ($SZ bytes gzip)"
base64 "$TARFILE"
echo "ROUTEA-ARTIFACTS-END"
rm -f "$TARFILE"
evidence "RA3A-S4 ladder artifacts emitted ($SZ bytes)"

echo "ROUTEA-GATE3A COMPLETE: ALL GATES GREEN"
exit 0
