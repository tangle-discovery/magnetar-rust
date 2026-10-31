#!/usr/bin/env bash
# Run from the repository root, with cargo/rustc on PATH. Output must be new.
set -eu
dest="${1:?usage: bash artifacts/verify-growth/lead-j/rerun-native.sh NEW_OUTPUT_DIR}"
test ! -e "$dest"
cargo build --release --offline --locked
bash scripts/selfcheck.sh
python3 scripts/check-current-binding.py --out "$dest" --seed 492e20b9c00d48b146507a70271c31837b1dad0d9052395ce9a117abb69f135d
