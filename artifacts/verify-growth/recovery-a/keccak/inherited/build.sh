#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
python3 artifacts/verify-growth/guests-a/gen-keccak.py
python3 artifacts/verify-growth/guests-a/gen-merkle.py
mkdir -p target/guests-stage
for name in keccak-f1600 sha256-merkle-path; do
  rustc --edition 2021 -C opt-level=3 -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf -C link-arg=-Tguests/link.ld -C link-arg=--build-id=none "guests/src/$name/main.rs" -o "target/guests-stage/$name.raw.elf"
  target/release/normalize "target/guests-stage/$name.raw.elf" "guests/bin/$name.elf"
  cp "guests/bin/$name.elf" "guests/$name.elf"
done
