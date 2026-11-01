#!/usr/bin/env bash
set -euo pipefail
# Run from repo after the exact offline release build and native-binding run.
out=${1:?native-binding output directory}
artifact_dir=artifacts/prover-rate/d/virtual
target_dir=${CARGO_TARGET_DIR:-target}
rustc --edition=2021 -C opt-level=3 -C panic=abort \
  -L dependency="$target_dir/release/deps" \
  --extern mprove="$target_dir/release/libmprove.rlib" \
  --extern mspartan="$target_dir/release/libmspartan.rlib" \
  --extern mfield="$target_dir/release/libmfield.rlib" \
  --extern mhash="$target_dir/release/libmhash.rlib" \
  --extern mpoly="$target_dir/release/libmpoly.rlib" \
  --extern msumcheck="$target_dir/release/libmsumcheck.rlib" \
  --extern marith="$target_dir/release/libmarith.rlib" \
  --extern mvm="$target_dir/release/libmvm.rlib" \
  "$artifact_dir/native-prefix.rs" -o "$out/native-prefix"
"$out/native-prefix" guests/fibonacci.elf "$out/input.bin" "$out/vk.bin" "$out/proof.bin" "$out/public.json"
