#!/usr/bin/env bash
# Reproduces a diagnostic improvement; strict4096 is still a failing gate.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
result_dir="${1:?usage: bash artifacts/verify-growth-d/merkle/resume/rerun.sh NEW_RESULT_DIRECTORY}"
cargo build --release --offline --locked
python3 artifacts/verify-growth-d/merkle/resume/generate-registers.py --duplicate-schedule --seed-registers
MERKLE_LINK=artifacts/verify-growth-d/merkle/resume/link-registers.ld \
MERKLE_SOURCE=artifacts/verify-growth-d/merkle/resume/registers-duplicated-seed/main.rs \
MERKLE_BUILD_NAME=resume/registers-duplicated-seed \
bash artifacts/verify-growth-d/merkle/build.sh
python3 artifacts/verify-growth-d/merkle/measure.py \
  --source-dir artifacts/verify-growth-d/merkle/resume/registers-duplicated-seed \
  --elf artifacts/verify-growth-d/merkle/resume/registers-duplicated-seed.elf \
  --seeds artifacts/verify-growth-d/merkle/resume/source-bound/seeds.json \
  --qemu --out "$result_dir"
