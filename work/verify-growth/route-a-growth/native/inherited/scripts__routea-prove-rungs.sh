#!/usr/bin/env bash
# routea-prove-rungs.sh — prove the listed route-A ladder rungs on HEAD,
# cold-verify each, print the four numbers, and emit THOSE rungs'
# artifacts as one base64 tar on stdout immediately (small jobs: the
# all-in-one 3a job hit the gate watchdog). Usage:
#   routea-prove-rungs.sh "shape:12 shape:16 ..." [outdir-stem]
set -u
set -o pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
LOGDIR="${ROUTEA_LOGDIR:-/tmp/routea-rungs}"
mkdir -p "$LOGDIR"
SEED_HEX="c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"
THREADS=6
RUNGS="${1:?usage: routea-prove-rungs.sh \"shape:k ...\"}"

fail() { echo "ROUTEA-RUNGS FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

if cargo build --release --offline --locked >"$LOGDIR/build.log" 2>&1; then
  evidence "build OK"
else
  rc=$?
  tail -5 "$LOGDIR/build.log" >&2
  fail "build rc=$rc"
fi
BIN="$CARGO_TARGET_DIR/release"
W=/tmp/opencode/routea-ladder
mkdir -p "$W"
printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64 and all(c in "0123456789abcdef" for c in h), "bad seed hex"; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$W/seed.bin" || fail "seed write"

DIDS=""
for RUNG in $RUNGS; do
  G="${RUNG%%:*}"; K="${RUNG##*:}"
  ELF="$ROOT/guests/scale/bin/$G.e$K.elf"
  [ -f "$ELF" ] || fail "missing ELF $ELF"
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
  evidence "RUNG $G e$K: prove ${P_WALL}ms (${RATE} cyc/s) peakRSS $((P_RSS/1048576))MiB proof ${P_BYTES}B verify-cold ${V_WALL}ms ACCEPT"
  DIDS="$DIDS $D"
done

TARFILE=$(mktemp /tmp/routea-rung-tar.XXXXXX.tar.gz)
( cd "$ROOT" && tar czf "$TARFILE" $DIDS ) || { rm -f "$TARFILE"; fail "tar"; }
SZ=$(stat -c%s "$TARFILE")
[ "$SZ" -gt 100000 ] || { rm -f "$TARFILE"; fail "artifacts tar only $SZ bytes"; }
echo "ROUTEA-ARTIFACTS-BEGIN ($SZ bytes gzip)"
base64 "$TARFILE"
echo "ROUTEA-ARTIFACTS-END"
rm -f "$TARFILE"
evidence "artifacts emitted for:$DIDS ($SZ bytes)"
echo "ROUTEA-RUNGS COMPLETE"
exit 0
