#!/usr/bin/env bash
# Run from repo/. Original source and binary digests live in freeze.json.
set -euo pipefail
export PATH="/opt/cache/cargo/bin:$PATH"
unset RUSTC_WRAPPER
AUDIT_DIR=artifacts/prover-rate/stage-profile
cargo build --release --offline --locked
bash scripts/selfcheck.sh
python3 "$AUDIT_DIR/analyze.py" --calibrate
test "$(rustc --version | cut -d' ' -f2)" = 1.90.0
git diff --quiet 9a945f651e3b2f2e1b1e78901c497ea10b9872e5 -- Cargo.toml Cargo.lock .cargo crates vendor guests/tools
target/release/rvrun "$AUDIT_DIR/fibonacci-scale.e20.elf" cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 --cycles 1048576
rustc --edition 2021 -C opt-level=3 -C panic=abort "$AUDIT_DIR/census.rs" \
  -L dependency=target/release/deps --extern mvm=target/release/libmvm.rlib \
  --extern mprove=target/release/libmprove.rlib --extern mpcs=target/release/libmpcs.rlib \
  -o "$AUDIT_DIR/census-rerun"
"$AUDIT_DIR/census-rerun" "$AUDIT_DIR/fibonacci-scale.e20.elf" "$AUDIT_DIR/seed.bin"
MAGNETAR_TIMING=1 python3 "$AUDIT_DIR/measure.py" --out "$AUDIT_DIR/rerun-native" -- \
  target/release/magnetar-prove --program "$AUDIT_DIR/fibonacci-scale.e20.elf" \
  --input "$AUDIT_DIR/seed.bin" --cycles 1048576 --proof "$AUDIT_DIR/rerun-proof.bin" \
  --public "$AUDIT_DIR/rerun-public.json"
python3 "$AUDIT_DIR/analyze.py" "$AUDIT_DIR/rerun-native"
target/release/magnetar-preprocess --program "$AUDIT_DIR/fibonacci-scale.e20.elf" --vk "$AUDIT_DIR/rerun-vk.bin"
python3 "$AUDIT_DIR/measure.py" --out "$AUDIT_DIR/rerun-verify" -- \
  target/release/magnetar-verify --vk "$AUDIT_DIR/rerun-vk.bin" --cycles 1048576 \
  --proof "$AUDIT_DIR/rerun-proof.bin" --public "$AUDIT_DIR/rerun-public.json"
