#!/usr/bin/env bash
# verify-warm-heavy.sh — prove the TAPE-HEAVY ladder rungs once, so verify
# can be measured (warm, in-process) without re-proving (owner: s8
# verify-lagfold). HARDENED per storage-owner finding 2026-10-25: every step
# asserts its RC; each rung ends with an EVIDENCE line listing the artifact
# sizes; the final tar payload must be non-empty or the job fails. Existing
# ELFs only: stream-copy-scale e12/e20 + tapeflood-scale e12/e14/e16.
# Fresh DETERMINISTIC seed; artifacts under benches/verify-scale/<shape>/.
# Emits one base64 tar on stdout (same framing as verify-ladder.sh).
set -u
set -o pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT="$ROOT/benches/verify-scale"
SEED_HEX="${SEED_HEX:-c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222}"

fail() { echo "VERIFY-WARM-HEAVY FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

echo "=== verify-warm-heavy: build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || fail "build"
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || fail "missing $BIN/$b"
done
evidence "build OK"

RUNGS="stream-copy-scale:12 stream-copy-scale:20 tapeflood-scale:12 tapeflood-scale:14 tapeflood-scale:16"
echo "=== verify-warm-heavy: seed $SEED_HEX"
for RUNG in $RUNGS; do
  G="${RUNG%%:*}"; K="${RUNG##*:}"
  ELF="$ROOT/guests/scale/bin/$G.e$K.elf"
  [ -f "$ELF" ] || { echo "missing $ELF; SKIPPING rung (not a failure)" >&2; continue; }
  D="$OUT/$G/e$K"
  mkdir -p "$D"
  if [ -f "$D/proof.bin" ] && [ -f "$D/vk.bin" ] && [ -f "$D/public.json" ] && [ -s "$D/seed.bin" ]; then
    echo "=== $G e$K: artifacts exist, skip prove"
    evidence "$G e$K reused: proof=$(stat -c%s "$D/proof.bin")B"
    continue
  fi
  if ! printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64 and all(c in "0123456789abcdef" for c in h), "bad seed hex"; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$D/seed.bin"; then
    fail "seed write FAILED for $G e$K"
  fi
  echo "=== $G e$K: preprocess"
  "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" > "$D/preprocess.log" 2>&1 || fail "$G e$K preprocess (log $D/preprocess.log)"
  echo "=== $G e$K: prove"
  MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || fail "$G e$K prove rc=$? (log $D/prove.log)"
  echo "=== $G e$K: cold verify smoke (must ACCEPT)"
  MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$D/vk.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/verify-timing.log" 2>&1 || { grep -E 'REJECT' "$D/verify-timing.log" | head -2 >&2; fail "$G e$K verify (log $D/verify-timing.log)"; }
  echo "  attribution: $(grep -E 'lag[0-9]+:polys' "$D/verify-timing.log" | sed 's/\[mpcs-timing\] *//' | sort -u | tr '\n' ' ')"
  evidence "$G e$K proved+verified: proof=$(stat -c%s "$D/proof.bin")B vk=$(stat -c%s "$D/vk.bin")B public=$(stat -c%s "$D/public.json")B"
done

echo "=== verify-warm-heavy: emitting artifacts (base64 tar, stdout)"
TARFILE=$(mktemp /tmp/vwh-tar.XXXXXX.tar.gz)
( cd "$ROOT" && tar czf "$TARFILE" benches/verify-scale/stream-copy-scale benches/verify-scale/tapeflood-scale 2>/dev/null ) || { rm -f "$TARFILE"; fail "tar creation"; }
[ -s "$TARFILE" ] || { rm -f "$TARFILE"; fail "tar payload empty"; }
base64 -w 0 "$TARFILE"
rm -f "$TARFILE"
echo
echo "=== verify-warm-heavy: done"
