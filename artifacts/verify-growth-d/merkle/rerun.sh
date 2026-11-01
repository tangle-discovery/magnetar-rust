#!/usr/bin/env bash
# Reproduce diagnostic improvement while reporting the fixed4096 failure.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
out="${1:-artifacts/verify-growth-d/merkle/rerun}"
test ! -e "$out"
mkdir -p "$out"
cargo build --release --offline --locked > "$out/offline-build.log" 2>&1
python3 "${MERKLE_GENERATOR:-artifacts/verify-growth-d/merkle/generate.py}"
MERKLE_BUILD_NAME=candidate bash artifacts/verify-growth-d/merkle/build.sh > "$out/guest-build.log" 2>&1
python3 artifacts/verify-growth-d/merkle/measure.py \
 --elf artifacts/verify-growth-d/merkle/candidate.elf --out "$out/counts" \
 --seeds artifacts/verify-growth-d/merkle/v8/seeds.json --qemu \
 --source-dir "${MERKLE_SOURCE_DIR:-artifacts/verify-growth-d/merkle/candidate-src}"
python3 artifacts/verify-growth-d/merkle/proof-pair.py \
 --before artifacts/verify-growth-d/merkle/before.elf \
 --after artifacts/verify-growth-d/merkle/candidate.elf \
 --seed 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
 --out "$out/native"
printf '%s\n' 'MERKLE_PARTIAL: diagnostics pass; strict4096fit=false; existence of a faithful4096 implementation UNKNOWN'
