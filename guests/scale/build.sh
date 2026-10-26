#!/usr/bin/env bash
# guests/scale/build.sh — build the paper-scale bench guests (owner: scale-bench
# engineer). NOT part of the 15-guest manifest: everything lives under
# guests/scale/, and nothing here touches guests/bin, guests/*.elf, a manifest
# ELF, or magnetar.json.
#
# Shapes (all real uncompressed RV64I programs, ECALL exit, same link.ld and
# rustc recipe as guests/build.sh; iteration count is a compile-time constant
# taken from env SCALE_ITERS, so trace length is input-independent):
#   fibonacci-scale    (x,y) <- (y,x+y) ITERS times                (ALU chain)
#   sha256-scale       chain ITERS SHA-256 compressions of a 32B block
#   keccak-f1600-scale ITERS Keccak-f[1600] permutations            (bit-heavy)
#   stream-copy-scale  ITERS rounds of a 64-u64-word buffer copy    (mem-heavy)
#
# For every requested log2T point in $POINTS (default "20 21 22") the script
# calibrates cycles/iteration FRESH with the reference interpreter (rvrun,
# two-point linear fit retired = c0 + c1*ITERS), picks ITERS so retired lands
# at ~98% of 2^log2T (safely inside the (2^(log2T-1), 2^log2T] bucket the
# trace-driven T pads to), compiles+normalizes to
# guests/scale/bin/<shape>.e<log2T>.elf, and re-runs rvrun on the final ELF to
# CONFIRM the retired count is in bucket. Calibration records land in
# guests/scale/calib.csv (committed with the ELFs' sources; the ELFs themselves
# are rebuilt deterministically from this script).
#
# Usage: guests/scale/build.sh [--points "20 21 22"] [--shapes "..."] [--probe-skip]
# Env:   CARGO_TARGET_DIR (as usual), SCALE_SEED_HEX (64 hex chars; default
#        below, chosen once from /dev/urandom 2026-10-21 for reproducibility).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
STAGE="$TARGET_DIR/guests-scale-stage"
NORM="$TARGET_DIR/release/normalize"
RVRUN="$TARGET_DIR/release/rvrun"

POINTS="20 21 22"
SHAPES="fibonacci-scale sha256-scale keccak-f1600-scale stream-copy-scale"
CALIB_CSV="guests/scale/calib.csv"
SCALE_SEED_HEX="${SCALE_SEED_HEX:-cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2}"

while [ $# -gt 0 ]; do
  case "$1" in
    --points) POINTS="$2"; shift 2 ;;
    --shapes) SHAPES="$2"; shift 2 ;;
    *) echo "guests/scale/build.sh: unknown arg $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$STAGE" guests/scale/bin

echo "== building normalize + rvrun =="
cargo build -p normalize --release --offline --locked

compile_guest() { # src_dir out_elf iters  (extra rustc env via $GUEST_ENV)
  local SRC="$1" OUT="$2" ITERS="$3"
  ( cd "$ROOT" && env ${GUEST_ENV:-} SCALE_ITERS="$ITERS" rustc --edition 2021 \
      -C opt-level=3 \
      -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb \
      -C panic=abort \
      -C code-model=small \
      --target riscv64imac-unknown-none-elf \
      -C link-arg=-T"$ROOT/guests/link.ld" \
      -C link-arg=--build-id=none \
      "$SRC" \
      -o "$OUT.raw.elf" )
  "$NORM" "$OUT.raw.elf" "$OUT.elf"
}

rv_cycles() { # elf -> prints retired cycles (stderr of rvrun)
  local OUT
  if ! OUT="$("$RVRUN" "$1" "$SCALE_SEED_HEX" --cycles 40000000 2>&1 >/dev/null)"; then
    echo "rvrun FAILED on $1: $OUT" >&2; exit 1
  fi
  <<<"$OUT" grep -oP 'cycles: \K[0-9]+'
}

[ -f "$CALIB_CSV" ] || printf 'shape,log2t,iters,c0,c1,retired_rvrun,in_bucket\n' > "$CALIB_CSV"

# tapeflood-scale (the OUTPUT-HEAVY battery shape): emitted words per class
# — 8 B each at a measured 11.0 retired cycles/word (rvrun two-point fit,
# 2026-10-22), so 2^12 -> 2864 B (lq 12 — the ABI caps class-2^12 output
# at ~2.9 KiB: 8 B per 11 cycles means 4096 B cannot retire inside 2^12;
# the honest max emission, disclosed in the battery results), 2^14 -> 8 KiB
# (lq 13, the ruler's disclosed crash class), 2^16 -> 16 KiB (lq 14, the
# known green ceiling row). Outputs > 32 KiB are OUT of scope (declared gap
# tape-output-length-ceiling) and get no entry here.
tapeflood_out_words() { # K -> words (empty = class not drawn)
  case "$1" in
    12) echo 358 ;;
    13) echo 700 ;;
    14) echo 1024 ;;
    15) echo 1536 ;;
    16) echo 2048 ;;
    *) echo "" ;;
  esac
}

GUEST_ENV=""

calibrate_shape() { # -> C0/C1PIT (two-point fit at 64/192 iters)
  P1=64; P2=192
  echo "== $SHAPE: calibrating (probes $P1/$P2 iterations, env: ${GUEST_ENV:-none}) =="
  compile_guest "$src" "$STAGE/$SHAPE.probe1" "$P1"
  compile_guest "$src" "$STAGE/$SHAPE.probe2" "$P2"
  local A B
  A=$(rv_cycles "$STAGE/$SHAPE.probe1.elf")
  B=$(rv_cycles "$STAGE/$SHAPE.probe2.elf")
  read -r C0 C1PIT <<<$(python3 - "$A" "$B" "$P1" "$P2" <<'EOF'
import sys
c1, c2, p1, p2 = (int(x) for x in sys.argv[1:5])
slope = (c2 - c1) / (p2 - p1)
inter = c1 - slope * p1
print(int(inter), slope)
EOF
)
  echo "   c0=$C0 c1=$C1PIT cycles/iter (rvrun probes: $A @ $P1, $B @ $P2)"
}

build_point() { # SHAPE K CALIB_NAME -> compile + confirm in-bucket
  local SHAPE="$1" K="$2" NAME="$3" ITERS RET IN
  # target ~98% of 2^K retired: safely inside the (2^(K-1), 2^K] bucket
  ITERS=$(python3 - "$K" "$C0" "$C1PIT" <<'EOF'
import sys
k, c0, c1 = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
target = 0.98 * (2 ** k)
n = int((target - c0) / c1)
print(max(1, n))
EOF
)
  echo "== $SHAPE e$K: ITERS=$ITERS ${GUEST_ENV:-}=="
  compile_guest "$src" "guests/scale/bin/$SHAPE.e$K" "$ITERS"
  RET=$(rv_cycles "guests/scale/bin/$SHAPE.e$K.elf")
  IN=$(python3 - "$K" "$RET" <<'EOF'
import sys
k, ret = int(sys.argv[1]), int(sys.argv[2])
print("yes" if 2**(k-1) < ret <= 2**k else "NO")
EOF
)
  printf '%s,%s,%s,%s,%s,%s,%s\n' "$NAME" "$K" "$ITERS" "$C0" "$C1PIT" "$RET" "$IN" >> "$CALIB_CSV"
  if [ "$IN" != "yes" ]; then
    echo "guests/scale: $SHAPE e$K retired $RET NOT in (2^$((K-1)), 2^$K] — calibration drift" >&2
    exit 1
  fi
  echo "   retired=$RET (bucket 2^$K: ok)"
}

for SHAPE in $SHAPES; do
  src="guests/scale/src/$SHAPE/main.rs"
  [ -f "$src" ] || { echo "guests/scale: MISSING source $src" >&2; exit 1; }
  if [ "$SHAPE" = "tapeflood-scale" ]; then
    # OUTPUT-HEAVY: the emitted word count differs per class, so calibrate
    # per (shape, class) point rather than once per shape.
    for K in $POINTS; do
      OW="$(tapeflood_out_words "$K")"
      if [ -z "$OW" ]; then
        echo "== tapeflood-scale: no output-size entry for 2^$K (out of scope) =="
        continue
      fi
      GUEST_ENV="SCALE_OUT_WORDS=$OW"
      calibrate_shape
      build_point "$SHAPE" "$K" "tapeflood-scale-w$OW"
      GUEST_ENV=""
    done
    continue
  fi
  # --- fresh two-point calibration (retired = c0 + c1 * ITERS) ---
  calibrate_shape
  for K in $POINTS; do
    build_point "$SHAPE" "$K" "$SHAPE"
  done
done

echo "== scale guests built: guests/scale/bin/*.elf ; calibration in $CALIB_CSV =="
