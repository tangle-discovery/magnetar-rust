#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small \
  --target riscv64imac-unknown-none-elf \
  -C link-arg=-Tartifacts/verify-growth-d/merkle/link-low.ld -C link-arg=--build-id=none \
  guests/src/sha256-merkle-path/main.rs \
  -o artifacts/verify-growth-d/merkle/candidate.raw.elf
target/release/normalize artifacts/verify-growth-d/merkle/candidate.raw.elf \
  artifacts/verify-growth-d/merkle/candidate.elf
