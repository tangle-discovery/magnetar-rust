#!/usr/bin/env bash
# check-fit: build the fresh-ELF rehearsal guests (NOT part of the 15-guest
# manifest) exactly the way guests/build.sh builds the real ones.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
STAGE="$TARGET_DIR/guests-stage"
NORM="$TARGET_DIR/release/normalize"
cargo build -p normalize --release
for name in checkfit-loop12 checkfit-loop14 checkfit-memheavy checkfit-maxdata; do
  src="guests/src/$name/main.rs"
  echo "== $name =="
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
  "$NORM" "$STAGE/$name.raw.elf" "guests/bin/$name.elf"
done
echo "== fresh guests built =="
