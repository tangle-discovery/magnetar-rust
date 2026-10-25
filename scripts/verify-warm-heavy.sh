#!/usr/bin/env bash
# verify-warm-heavy.sh — prove the TAPE-HEAVY ladder rungs once, so verify
# can be measured (warm, in-process) without re-proving (owner: s8
# verify-lagfold). Existing ELFs only: stream-copy-scale e12/e20 (the
# growth-clause endpoints) + tapeflood-scale e12/e14/e16 (mid curve).
# Fresh DETERMINISTIC seed; artifacts under benches/verify-scale/<shape>/.
# Emits one base64 tar on stdout (same framing as verify-ladder.sh).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT="$ROOT/benches/verify-scale"
SEED_HEX="${SEED_HEX:-c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222}"

echo "=== verify-warm-heavy: build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || exit 1
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b" >&2; exit 1; }
done

RUNGS="stream-copy-scale:12 stream-copy-scale:20 tapeflood-scale:12 tapeflood-scale:14 tapeflood-scale:16"
echo "=== verify-warm-heavy: seed $SEED_HEX"
for RUNG in $RUNGS; do
  G="${RUNG%%:*}"; K="${RUNG##*:}"
  ELF="$ROOT/guests/scale/bin/$G.e$K.elf"
  [ -f "$ELF" ] || { echo "missing $ELF; skip" >&2; continue; }
  D="$OUT/$G/e$K"
  mkdir -p "$D"
  printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64 and all(c in "0123456789abcdef" for c in h), "bad seed hex"; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$D/seed.bin" || { echo "seed write FAILED for $G e$K" >&2; exit 2; }
  if [ -f "$D/proof.bin" ] && [ -f "$D/vk.bin" ] && [ -f "$D/public.json" ]; then
    echo "=== $G e$K: artifacts exist, skip prove"
    continue
  fi
  echo "=== $G e$K: preprocess"
  "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" > "$D/preprocess.log" 2>&1 || { echo "$G e$K preprocess FAILED" >&2; exit 2; }
  echo "=== $G e$K: prove"
  MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || { echo "$G e$K prove FAILED rc=$?" >&2; exit 2; }
  echo "=== $G e$K: cold verify smoke"
  MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$D/vk.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/verify-timing.log" 2>&1 || { echo "$G e$K verify FAILED" >&2; exit 2; }
  grep -E 'lag[0-9]+:(fused|polys)' "$D/verify-timing.log" | sort -u | head -8 || true
  PB=$(stat -c%s "$D/proof.bin")
  echo "$G e$K: proof=${PB}B done"
done

echo "=== verify-warm-heavy: emitting artifacts (base64 tar, stdout)"
( cd "$ROOT" && tar czf - benches/verify-scale/stream-copy-scale benches/verify-scale/tapeflood-scale 2>/dev/null ) | base64 -w 0
echo
echo "=== verify-warm-heavy: done"
