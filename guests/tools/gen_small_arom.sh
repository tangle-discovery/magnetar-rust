#!/usr/bin/env bash
# gen_small_arom.sh — the small-a_rom battery: guests pinned to a_rom bins
# 3..6 (the geometry where the committed bit-table padding exceeded the
# stage claim width before the zero-extension fix).
#
#   fresh-tiny3-exit.elf    a_rom=3  exit-only probe (root's measured probe)
#   fresh-tiny4-shift.elf   a_rom=4  read+xor/shift+emit probe
#   fresh-tiny5-seedcmp.elf a_rom=5  4 reads + input-dependent branch probe
#   fresh-ar3.elf           a_rom=3  read + ANDI-consume + halt (7 ROM rows)
#   fresh-ar4.elf           a_rom=4  read + XORI + LE64 emit (10 ROM rows)
#   fresh-ar5.elf           a_rom=5  3-word shift/xor fold + emit
#   fresh-ar6.elf           a_rom=6  4-word double-read mix + emit
#
# The three fresh-tiny* binaries are the ROOT's probe ELFs verbatim (the
# measured evidence for the fix); their sources live in guests/src/ and
# rebuild to identical semantics (rustc flag drift can change bytes; e.elf
# rebuilds byte-identically, the other two only semantically). The four
# fresh-ar* guests are fully reproducible from this script.
#
# Checks: a_rom bin per guest (parsed from the vk), then execution output
# vs the independent interpreter (fresh_battery.py expect) at two seeds.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
STAGE="$TARGET_DIR/guests-stage"
NORM="$TARGET_DIR/release/normalize"
RVRUN="$TARGET_DIR/release/rvrun"
PRE="$TARGET_DIR/release/magnetar-preprocess"
FRESH="$ROOT/guests/fresh"
SEED_A=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
SEED_B=1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2

cargo build -p normalize --release
mkdir -p "$STAGE"

SWEEP=(fresh-ar3 fresh-ar4 fresh-ar5 fresh-ar6)

for name in "${SWEEP[@]}"; do
  src="guests/src/$name/main.rs"
  echo "== rustc $name =="
  rustc --edition 2021 \
    -C opt-level=3 \
    -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb \
    -C panic=abort \
    -C code-model=small \
    --target riscv64imac-unknown-none-elf \
    -C link-arg=-T"$ROOT/guests/link.ld" \
    -C link-arg=--build-id=none \
    "$src" \
    -o "$STAGE/$name.raw.elf"
  "$NORM" "$STAGE/$name.raw.elf" "$FRESH/$name.elf"
done

echo "== a_rom bins =="
# vk layout: magic(4)+version(4)+security(2)+flags(1)+sha(32)+cm_rom(32)
# -> log_rows_rom u32 at offset 75.
check_arom() {
  local elf="$1" want="$2"
  "$PRE" --program "$elf" --vk "$STAGE/vk-check.bin"
  local got
  got="$(python3 -c "
import struct
b = open('$STAGE/vk-check.bin','rb').read()
print(struct.unpack_from('<I', b, 75)[0])
")"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: $elf a_rom=$got want=$want" >&2
    exit 1
  fi
  echo "$elf a_rom=$got OK"
}
check_arom "$FRESH/fresh-tiny3-exit.elf" 3
check_arom "$FRESH/fresh-tiny4-shift.elf" 4
check_arom "$FRESH/fresh-tiny5-seedcmp.elf" 5
check_arom "$FRESH/fresh-ar3.elf" 3
check_arom "$FRESH/fresh-ar4.elf" 4
check_arom "$FRESH/fresh-ar5.elf" 5
check_arom "$FRESH/fresh-ar6.elf" 6

echo "== outputs vs independent model (2 seeds) =="
for f in "$FRESH"/fresh-tiny3-exit.elf "$FRESH"/fresh-tiny4-shift.elf \
         "$FRESH"/fresh-tiny5-seedcmp.elf "$FRESH"/fresh-ar3.elf \
         "$FRESH"/fresh-ar4.elf "$FRESH"/fresh-ar5.elf "$FRESH"/fresh-ar6.elf; do
  for seed in "$SEED_A" "$SEED_B"; do
    want="$(python3 guests/tools/fresh_battery.py expect "$f" "$seed" | cut -d' ' -f1)"
    got="$("$RVRUN" "$f" "$seed" 2>/dev/null || true)"
    if [[ "$got" != "$want" ]]; then
      echo "FAIL: $(basename "$f") seed $seed: rvrun=$got model=$want" >&2
      exit 1
    fi
  done
  echo "$(basename "$f") model OK"
done
echo "small-a_rom battery: all bins + models OK"
