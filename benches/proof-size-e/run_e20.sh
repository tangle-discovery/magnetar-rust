#!/usr/bin/env bash
# Durable job entry point. Use the sandbox process manager when an agent must
# yield before completion; an interactive exec session can disappear on yield.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
diagnostic_out="${1:?usage: run_e20.sh OUTPUT_DIRECTORY}"
cd "$repo_root"
diagnostic_out="$(realpath "$diagnostic_out")"
test -f "$diagnostic_out/identity.json"
test -f "$diagnostic_out/input.bin"
test -f "$diagnostic_out/vk.bin"
# A fresh collector directory makes accidental duplicate execution fail closed.
export MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8
python3 benches/prover-profile/native-j.py \
  --out "$diagnostic_out/native-managed" \
  --identity "$diagnostic_out/identity.json" -- \
  target/release/magnetar-prove \
  --program guests/scale/bin/fibonacci-scale.e20.elf \
  --input "$diagnostic_out/input.bin" --cycles 1048576 \
  --proof "$diagnostic_out/proof.bin" --public "$diagnostic_out/public.json"
python3 benches/proof-size-e/account.py \
  --directory "$diagnostic_out" \
  --program guests/scale/bin/fibonacci-scale.e20.elf \
  --source c69deb14923aca9939ab40dc8ee7c7ee179f5029 \
  --cross-program guests/committed/hot-cell-increment.elf \
  --out "$diagnostic_out/account.json"
