#!/usr/bin/env bash
# tf_max.sh — verdict-hunt OUTPUT-HEAVY uncovered cells (2026-10-25).
#
# The v6 mirror battery runs tapeflood-scale at classes 12/14/16 with
# NON-maximal outputs (8 KiB @2^14, 16 KiB @2^16; per-class ABI max at
# ~11 retired/word is ~11.6 KiB / ~46.5 KiB) and never at odd classes.
# The hidden ruler draws output-heavy FRESH guests at ANY (class, out_len)
# inside the ABI envelope — these cells were never measured:
#   e14-max 1450 w (11,600 B)   e15-max 2900 w (23,200 B)
#   e16-max 5800 w (46,400 B)   [odd classes 13/15 run via v6-battery]
#
# Build recipe = guests/scale/build.sh's own (same rustc flags, link.ld,
# normalize, rvrun two-point calibration at the point's OUT_WORDS), then
# preprocess + prove (--cycles 2^K) + verify with peak RSS + wall, one
# prove at a time. OOM-kill / panic / verify-reject is a FINDING.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="$TARGET_DIR/release"
STAGE="$TARGET_DIR/guests-scale-stage"
NORM="$BIN/normalize"
RVRUN="$BIN/rvrun"
SRC="guests/scale/src/tapeflood-scale/main.rs"
SCALE_SEED_HEX="${SCALE_SEED_HEX:-cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2}"
W=/tmp/opencode/verdict-hunt-tfmax
mkdir -p "$STAGE" "$W" guests/scale/bin
python3 -c "import sys;sys.stdout.buffer.write(bytes.fromhex('$SCALE_SEED_HEX'))" > "$W/seed.bin"

POINTS="${TF_POINTS:-14:1450 15:2900 16:5800}"
PTIME="${TF_PROVE_TIMEOUT_S:-3600}"

cargo build -p normalize --release --offline --locked
command -v rustc >/dev/null || { echo "rustc missing"; exit 2; }

compile_guest() { # out_elf iters out_words
  env SCALE_ITERS="$2" SCALE_OUT_WORDS="$3" rustc --edition 2021 \
      -C opt-level=3 \
      -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb \
      -C panic=abort -C code-model=small \
      --target riscv64imac-unknown-none-elf \
      -C link-arg=-T"$ROOT/guests/link.ld" \
      -C link-arg=--build-id=none \
      "$SRC" -o "$1.raw.elf"
  "$NORM" "$1.raw.elf" "$1"
}

rv_cycles() {
  local OUT
  if ! OUT="$("$RVRUN" "$1" "$SCALE_SEED_HEX" --cycles 40000000 2>&1 >/dev/null)"; then
    echo "rvrun FAILED on $1: $OUT" >&2; exit 1
  fi
  <<<"$OUT" grep -oP 'cycles: \K[0-9]+'
}

echo "class,words,out_bytes,retired,in_bucket,prove_wall_s,prove_rss_MiB,proof_bytes,verify_ms,outcome"
for pt in $POINTS; do
  K="${pt%%:*}"; OW="${pt##*:}"
  elf="guests/scale/bin/tapeflood-max.e$K.elf"
  # two-point calibration AT this OUT_WORDS (probe binaries throwaway)
  compile_guest "$STAGE/tf.probe1" 64 "$OW"; A=$(rv_cycles "$STAGE/tf.probe1.elf")
  compile_guest "$STAGE/tf.probe2" 192 "$OW"; B=$(rv_cycles "$STAGE/tf.probe2.elf")
  ITERS=$(python3 - "$K" "$A" "$B" <<'EOF'
import sys
k, a, b = (int(x) for x in sys.argv[1:4])
slope = (b - a) / (192 - 64)
c0 = a - slope * 64
target = 0.98 * (2 ** k)
print(max(1, int((target - c0) / slope)))
EOF
)
  compile_guest "${elf%.elf}" "$ITERS" "$OW"
  RET=$(rv_cycles "$elf")
  IN=$(python3 -c "print('yes' if 2**($K-1) < $RET <= 2**$K else 'NO')")
  echo "tapeflood-max e$K: words=$OW ITERS=$ITERS retired=$RET in_bucket=$IN" >&2
  [ "$IN" = "yes" ] || { echo "e$K calibration FAILED (retired $RET)"; continue; }

  env MAGNETAR_THREADS=4 "$BIN/magnetar-preprocess" --program "$elf" --vk "$W/vk.bin" >/dev/null
  timeout $PTIME python3 scripts/peak_rss.py env MAGNETAR_THREADS=4 \
      "$BIN/magnetar-prove" --program "$elf" --input "$W/seed.bin" \
      --cycles $((1 << K)) --proof "$W/p.bin" --public "$W/pub.json" >"$W/rss.txt" 2>"$W/pr.log"
  read -r wall rss prc < <(awk '/^WALL_MS/{w=$2}/^PEAK_RSS_BYTES/{r=$2}/^EXIT/{e=$2}END{printf "%.1f %.1f %d", w/1000, r/1048576, e}' "$W/rss.txt")
  [ -n "${prc:-}" ] || { wall=0; rss=0; prc=124; }
  PB=$(stat -c%s "$W/p.bin" 2>/dev/null || echo 0)
  t0=$(date +%s.%N)
  VRC=skip
  if [ "${prc:-1}" -eq 0 ]; then
    if timeout 600 "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles $((1 << K)) \
        --proof "$W/p.bin" --public "$W/pub.json" >"$W/vf.log" 2>&1; then VRC=ok; else VRC=$?; fi
    [ "$VRC" = "ok" ] || { echo "VERIFY FAILED rc=$VRC:"; tail -2 "$W/vf.log"; }
  fi
  t1=$(date +%s.%N)
  vms=$(python3 -c "print(int(($t1-$t0)*1000))")
  OUT="OK"; [ "${prc:-1}" -eq 0 ] || OUT="PROVE-EXIT-$prc"
  grep -q panicked "$W/pr.log" && OUT="PANIC"
  echo "$K,$OW,$((OW*8)),$RET,$IN,$wall,$rss,$PB,$vms,$OUT"
done
echo "=== tf_max done $(date -u +%FT%TZ)"
