#!/usr/bin/env bash
# Rebuild and validate the retained rotated candidate. No integration or bar change.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
result_dir="${1:?usage: bash artifacts/verify-growth-d/merkle/representation/rerun.sh NEW_RESULT_DIRECTORY}"
mkdir "$result_dir"
unset RUSTC_WRAPPER
cargo build --release --offline --locked > "$result_dir/build.log" 2>&1
python3 artifacts/verify-growth-d/merkle/representation/generate-round8-shared.py
rustc --edition 2021 -C opt-level=3 \
  -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb \
  -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf \
  -C link-arg=-Tartifacts/verify-growth-d/merkle/resume/link-registers.ld \
  -C link-arg=--build-id=none \
  artifacts/verify-growth-d/merkle/representation/round8-shared/main.rs \
  -o "$result_dir/candidate.raw.elf" > "$result_dir/guest-build.log" 2>&1
target/release/normalize "$result_dir/candidate.raw.elf" "$result_dir/candidate.elf"
python3 artifacts/verify-growth-d/merkle/representation/sigma-discriminator.py > "$result_dir/sigma.json"
python3 artifacts/verify-growth-d/merkle/representation/control-taint.py \
  --elf "$result_dir/candidate.elf" --out "$result_dir/control.json"
python3 artifacts/verify-growth-d/merkle/representation/measure.py \
  --elf "$result_dir/candidate.elf" \
  --source-dir artifacts/verify-growth-d/merkle/representation/round8-shared \
  --qemu --out "$result_dir/fresh"
python3 artifacts/verify-growth-d/merkle/representation/measure.py \
  --elf "$result_dir/candidate.elf" \
  --source-dir artifacts/verify-growth-d/merkle/representation/round8-shared \
  --seeds artifacts/verify-growth-d/merkle/boundary-seeds.json --out "$result_dir/boundary"
python3 artifacts/verify-growth-d/merkle/representation/proof-pair.py \
  --before artifacts/verify-growth-d/merkle/resume/fused.elf \
  --after "$result_dir/candidate.elf" --out "$result_dir/proofs" \
  --seed 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
python3 artifacts/verify-growth-d/merkle/representation/fips-candidate.py --elf "$result_dir/candidate.elf" --out "$result_dir/fips.json"
printf '%s\n' 'MERKLE_REPRESENTATION_PARTIAL_PASS strict4096fit=FAIL universal_feasibility=UNKNOWN'
