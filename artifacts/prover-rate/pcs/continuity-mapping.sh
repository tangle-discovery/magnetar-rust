#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
unset RUSTC_WRAPPER
export MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8
cargo build --release --offline --locked > artifacts/prover-rate/pcs/continuity-mapping-build.log 2>&1
args=()
for crate in marith mfield mhash mpoly mprove mpcs mspartan msumcheck; do
    args+=(--extern "$crate=target/release/lib$crate.rlib")
done
rustc --edition=2021 -C opt-level=3 -C panic=abort artifacts/prover-rate/pcs/continuity-mapping.rs \
    -L dependency=target/release/deps "${args[@]}" -o artifacts/prover-rate/pcs/continuity-mapping-bin
artifacts/prover-rate/pcs/continuity-mapping-bin
