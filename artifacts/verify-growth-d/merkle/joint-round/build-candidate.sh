#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
OUT="${1:?usage: build-candidate.sh OUTPUT_DIRECTORY}"
test -d "$OUT"
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf \
  -C link-arg=-Tguests/src/sha256-merkle-path/link.ld \
  -C link-arg=--build-id=none "$OUT/main.rs" -o "$OUT/candidate.raw.elf"
target/release/normalize "$OUT/candidate.raw.elf" "$OUT/candidate.elf"
sha256sum "$OUT/candidate.elf"
