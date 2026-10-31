#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Rust toolchain/cache are environment prerequisites; dependencies are vendored.
env -u RUSTC_WRAPPER cargo build --release --offline --locked
args=()
for crate in mpcs mprove mvm mfield mhash; do
  lib="target/release/lib$crate.rlib"
  [ -f "$lib" ] || { echo "missing release rlib: $crate" >&2; exit 1; }
  args+=(--extern "$crate=$lib")
done
rustc --edition=2021 -C opt-level=3 -C panic=abort artifacts/prover-rate/pcs/audit.rs \
  -L dependency=target/release/deps "${args[@]}" -o artifacts/prover-rate/pcs/audit-bin
artifacts/prover-rate/pcs/audit-bin
