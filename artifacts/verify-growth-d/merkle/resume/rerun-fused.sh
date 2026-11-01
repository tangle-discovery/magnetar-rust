#!/usr/bin/env bash
# Complete full-workload diagnostic; <=4096 acceptance remains false.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
result_dir="${1:?usage: bash artifacts/verify-growth-d/merkle/resume/rerun-fused.sh NEW_RESULT_DIRECTORY}"
cargo build --release --offline --locked
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small \
  --target riscv64imac-unknown-none-elf \
  -C link-arg=-Tartifacts/verify-growth-d/merkle/resume/link-registers.ld \
  -C link-arg=--build-id=none \
  artifacts/verify-growth-d/merkle/resume/fused/main.rs \
  -o artifacts/verify-growth-d/merkle/resume/fused.raw.elf
target/release/normalize artifacts/verify-growth-d/merkle/resume/fused.raw.elf \
  artifacts/verify-growth-d/merkle/resume/fused.elf
python3 artifacts/verify-growth-d/merkle/resume/measure.py \
  --elf artifacts/verify-growth-d/merkle/resume/fused.elf \
  --seeds artifacts/verify-growth-d/merkle/resume/fused-check/seeds.json \
  --qemu --out "$result_dir"
