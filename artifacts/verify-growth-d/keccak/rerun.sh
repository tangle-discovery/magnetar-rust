#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
DEST="${1:?usage: rerun.sh fresh-output-directory}"
export RUSTC_WRAPPER=
cargo build --release --offline --locked
rustc --edition 2021 -O -C panic=abort artifacts/verify-growth/recovery-a/keccak/native-run.rs --extern mvm=target/release/libmvm.rlib -L dependency=target/release/deps -o target/keccak-native-d
python3 artifacts/verify-growth-d/keccak/gen-keccak-d.py
rustc --edition 2021 -C opt-level=3 -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf -C link-arg=-Tguests/link.ld -C link-arg=--build-id=none artifacts/verify-growth-d/keccak/candidate-main.rs -o target/keccak-d.raw.elf
target/release/normalize target/keccak-d.raw.elf target/keccak-d.elf
cmp target/keccak-d.elf guests/keccak-f1600.elf
python3 artifacts/verify-growth-d/keccak/measure.py --elf target/keccak-d.elf --source guests/src/keccak-f1600/main.rs --out "$DEST" --qemu
