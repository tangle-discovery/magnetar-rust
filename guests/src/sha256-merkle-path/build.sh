#!/usr/bin/env bash
# Build the owned Merkle source without replacing either committed incumbent ELF.
# Usage: bash guests/src/sha256-merkle-path/build.sh OUTPUT_DIRECTORY
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"
OUT="${1:?usage: build.sh OUTPUT_DIRECTORY}"
mkdir -p "$OUT"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
unset RUSTC_WRAPPER
cargo build -p normalize --release --offline --locked
rustc --version --verbose > "$OUT/compiler.txt"
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf \
  -C link-arg=-Tguests/src/sha256-merkle-path/link.ld \
  -C link-arg=--build-id=none \
  guests/src/sha256-merkle-path/main.rs -o "$OUT/candidate.raw.elf"
"$TARGET_DIR/release/normalize" "$OUT/candidate.raw.elf" "$OUT/candidate.elf"
sha256sum "$OUT/candidate.raw.elf" "$OUT/candidate.elf"
