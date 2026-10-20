#!/usr/bin/env bash
# gen_fresh_battery.sh — build the FRESH-ELF hardening battery:
#   1. rustc+normalize the four Rust-source guests (fresh-rc-*, the
#      guests/build.sh recipe)
#   2. emit the 21 Python-generated guests (fresh_battery.py gen) into
#      guests/fresh/
# then cross-check every guest's execution output against the independent
# models (fresh_battery.py expect / fresh_models.py expect) at two seeds.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
STAGE="$TARGET_DIR/guests-stage"
NORM="$TARGET_DIR/release/normalize"
RVRUN="$TARGET_DIR/release/rvrun"
FRESH="$ROOT/guests/fresh"
SEED_A=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
SEED_B=1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2

cargo build -p normalize --release
mkdir -p "$STAGE" "$FRESH"

RC_GUESTS=(fresh-rc-dataseg fresh-rc-loopmem fresh-rc-input fresh-rc-mixed)

for name in "${RC_GUESTS[@]}"; do
  src="guests/src/$name/main.rs"
  echo "== rustc $name =="
  rustc --edition 2021 \
    -C opt-level=3 \
    -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb \
    -C panic=abort \
    -C code-model=small \
    --target riscv64imac-unknown-none-elf \
    -C link-arg=-T"$ROOT/guests/link.ld" \
    -C link-arg=--build-id=none \
    "$src" \
    -o "$STAGE/$name.raw.elf"
  "$NORM" "$STAGE/$name.raw.elf" "$FRESH/$name.elf"
done

echo "== generating the 21 layout guests =="
python3 guests/tools/fresh_battery.py gen "$FRESH"

echo "== cross-check vs independent models =="
fail=0
for f in "$FRESH"/*.elf; do
  name="$(basename "$f" .elf)"
  for seed in "$SEED_A" "$SEED_B"; do
    got_hex="$("$RVRUN" "$f" "$seed" 2>/dev/null || true)"
    if [[ "$name" == fresh-rc-* ]]; then
      want_hex="$(python3 guests/tools/fresh_models.py expect "$name" "$seed")"
    else
      want_hex="$(python3 guests/tools/fresh_battery.py expect "$f" "$seed" | cut -d' ' -f1)"
    fi
    if [[ "$got_hex" != "$want_hex" ]]; then
      echo "MISMATCH $name seed $seed:"
      echo "  guest : $got_hex"
      echo "  model : $want_hex"
      fail=1
    fi
  done
done
if [[ "$fail" != 0 ]]; then
  echo "== fresh battery: MODEL MISMATCHES (above) =="
  exit 1
fi
echo "== all fresh guests match their independent models =="
