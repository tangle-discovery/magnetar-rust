#!/usr/bin/env bash
set -euo pipefail
EVM_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd -- "$EVM_DIR/../.." && pwd)
export CARGO_HOME="${EVM_CARGO_HOME:-/home/agent/.cargo-evm}"
export RUSTUP_HOME="${EVM_RUSTUP_HOME:-/home/agent/.rustup-evm}"
export PATH="$CARGO_HOME/bin:$PATH"
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
# The reference engine is a separate locked workspace. Build outside the repo
# so the production offline vendor source replacement does not affect crates.io.
cd -- "$(dirname -- "$REPO_DIR")"
cargo +1.88.0 build --release --locked --manifest-path "$EVM_DIR/engine/Cargo.toml"
cd -- "$REPO_DIR"
cargo +1.90.0 build --release --offline --locked --bin rvrun --bin magnetar-preprocess --bin magnetar-prove --bin magnetar-verify
python3 "$EVM_DIR/compare.py" --random 24 --prove --out "$EVM_DIR/results/current"
