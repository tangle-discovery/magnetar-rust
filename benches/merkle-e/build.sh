#!/usr/bin/env bash
# Rebuild only this worker's guest. Official build flags, unchanged ISA/ABI.
set -euo pipefail
cd "$(dirname "$0")/../.."
dest="${1:-benches/merkle-e/current}"
merkle_source="${MERKLE_SOURCE:-guests/src/sha256-merkle-path/main.rs}"
merkle_linker="${MERKLE_LINKER:-guests/link.ld}"
mkdir -p "$dest"
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb \
  -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf \
  -C link-arg=-T"$merkle_linker" -C link-arg=--build-id=none \
  "$merkle_source" -o "$dest/guest.raw.elf"
target/release/normalize "$dest/guest.raw.elf" "$dest/guest.elf"
sha256sum "$merkle_source" "$merkle_linker" "$dest/guest.raw.elf" "$dest/guest.elf"
