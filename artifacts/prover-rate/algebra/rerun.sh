#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
out=artifacts/prover-rate/algebra
export PATH="/opt/cache/cargo/bin:$PATH"
export RUSTC_WRAPPER=
cargo build --release --offline --locked
rustc --edition=2021 -C opt-level=3 -C panic=abort -L dependency=target/release/deps \
  --extern mprove=target/release/libmprove.rlib --extern marith=target/release/libmarith.rlib \
  --extern mspartan=target/release/libmspartan.rlib --extern mfield=target/release/libmfield.rlib \
  --extern mpoly=target/release/libmpoly.rlib --extern mhash=target/release/libmhash.rlib \
  --extern mvm=target/release/libmvm.rlib --extern mpcs=target/release/libmpcs.rlib \
  "$out/audit.rs" -o "$out/audit.bin"
MAGNETAR_THREADS="${MAGNETAR_THREADS:-8}" "$out/audit.bin" "${1:-guests/scale/bin/fibonacci-scale.e20.elf}"
