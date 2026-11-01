#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
ROOT_PATH="$PWD"
DEST="${1:?usage: rerun.sh fresh-output-directory}"
export PATH=/home/agent/.cargo/bin:$PATH
unset RUSTC_WRAPPER
mkdir -p "$DEST"
cargo build --release --offline --locked
rustc --edition 2021 -O -C panic=abort artifacts/verify-growth/recovery-a/keccak/native-run.rs --extern mvm=target/release/libmvm.rlib -L dependency=target/release/deps -o target/keccak-native-d
python3 artifacts/verify-growth-d/keccak/continuation/gen-final.py
rustc --edition 2021 -C opt-level=3 -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf -C link-arg=-Tguests/link.ld -C link-arg=--build-id=none artifacts/verify-growth-d/keccak/continuation/final-main.rs -o target/keccak-final-rerun.raw.elf
target/release/normalize target/keccak-final-rerun.raw.elf target/keccak-final-rerun.elf
cmp target/keccak-final-rerun.elf guests/keccak-f1600.elf
python3 artifacts/verify-growth-d/keccak/continuation/measure.py --elf target/keccak-final-rerun.elf --source guests/src/keccak-f1600/main.rs --out "$DEST/counts" --qemu
python3 artifacts/verify-growth-d/keccak/continuation/check-symbolic.py --after guests/src/keccak-f1600/main.rs --out "$DEST/symbolic.json"
python3 artifacts/verify-growth-d/keccak/continuation/proof-compare.py "$ROOT_PATH/$DEST/diagnostic" guests/keccak-f1600.elf
