#!/usr/bin/env bash
set -euo pipefail
out=${1:?native output directory}
program=${2:-guests/hot-cell-increment.elf}
artifact_dir=artifacts/prover-rate/d/virtual
target_dir=${CARGO_TARGET_DIR:-target}
args=()
for crate in mprove mspartan mfield mhash mpoly msumcheck marith mvm; do
  args+=(--extern "$crate=$target_dir/release/lib$crate.rlib")
done
rustc --edition=2021 -C opt-level=3 -C panic=abort -L "dependency=$target_dir/release/deps" \
  "${args[@]}" "$artifact_dir/native-store.rs" -o "$out/native-store"
"$out/native-store" "$program" "$out/input.bin" "$out/vk.bin" "$out/proof.bin" "$out/public.json"
