#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo run --release --offline --locked -p mprove --example shout_multihot -- --expect-legacy-accept
cargo run --release --offline --locked -p mprove --example shout_multihot
cargo test --lib --release --offline --locked -p mprove shout256 -- --nocapture
