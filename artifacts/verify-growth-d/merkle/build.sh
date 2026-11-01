#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
rustc --edition 2021 -C opt-level=${MERKLE_OPT:-3} \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small \
  --target riscv64imac-unknown-none-elf \
  -C link-arg=-T"${MERKLE_LINK:-artifacts/verify-growth-d/merkle/link-low.ld}" -C link-arg=--build-id=none \
  "${MERKLE_SOURCE:-artifacts/verify-growth-d/merkle/candidate-src/main.rs}" \
  -o artifacts/verify-growth-d/merkle/${MERKLE_BUILD_NAME:-candidate}.raw.elf
target/release/normalize artifacts/verify-growth-d/merkle/${MERKLE_BUILD_NAME:-candidate}.raw.elf \
  artifacts/verify-growth-d/merkle/${MERKLE_BUILD_NAME:-candidate}.elf
