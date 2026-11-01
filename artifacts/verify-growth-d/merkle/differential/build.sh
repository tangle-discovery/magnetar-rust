#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
OUT="${1:?candidate source directory}"
LINK="guests/src/sha256-merkle-path/link.ld"
if test -f "$OUT/link.ld"; then LINK="$OUT/link.ld"; fi
rustc --version --verbose > "$OUT/compiler.txt"
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf \
  -C "link-arg=-T$LINK" -C link-arg=--build-id=none \
  "$OUT/main.rs" -o "$OUT/candidate.raw.elf"
target/release/normalize "$OUT/candidate.raw.elf" "$OUT/candidate.elf"
sha256sum "$OUT/candidate.raw.elf" "$OUT/candidate.elf"
