#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
unset RUSTC_WRAPPER
export MAGNETAR_THREADS="${MAGNETAR_THREADS:-8}"
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-8}"
cargo build --release --offline --locked > artifacts/prover-rate/pcs/repair-native-build.log 2>&1
args=()
for crate in mfield mhash mprove mvm; do
  args+=(--extern "$crate=target/release/lib$crate.rlib")
done
rustc --edition=2021 -C opt-level=3 -C panic=abort artifacts/prover-rate/pcs/repair-native.rs \
    -L dependency=target/release/deps "${args[@]}" -o artifacts/prover-rate/pcs/repair-native-bin
artifacts/prover-rate/pcs/repair-native-bin
