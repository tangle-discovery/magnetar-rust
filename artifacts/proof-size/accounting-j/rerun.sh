#!/usr/bin/env bash
# Run in a repository whose protocol source matches the retained receipt.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="/nix/profile/bin:$PATH"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --offline --locked
rustc --edition=2021 -O -C panic=abort artifacts/proof-size/accounting-j/decode.rs \
  --extern mprove=target/release/libmprove.rlib --extern mpcs=target/release/libmpcs.rlib \
  -L dependency=target/release/deps -o artifacts/proof-size/accounting-j/decode
for mode in current-small current-e20; do
  python3 artifacts/proof-size/accounting-j/account.py \
    --receipt "artifacts/proof-size/accounting-j/$mode/receipt.json"
  python3 artifacts/proof-size/accounting-j/test_account.py "$mode"
  python3 artifacts/proof-size/accounting-j/proof_controls.py "$mode"
done
