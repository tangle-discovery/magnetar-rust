#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
D=artifacts/verify-growth-d/keccak/joint-s9
DEST="${1:?usage: rerun-s9.sh fresh-directory [--source-counts-only]}"
mkdir -p "$DEST"
unset RUSTC_WRAPPER
cargo build --release --offline --locked >"$DEST/build.log" 2>&1
python3 "$D/gen-sparse.py" --search "$D/graph-seed.json" --sparse "$D/sparse-seed.json" --out "$DEST/main.rs"
cmp "$DEST/main.rs" guests/src/keccak-f1600/main.rs
python3 "$D/check-sparse.py" --source "$DEST/main.rs" --out "$DEST/symbolic.json"
GUEST_COMPILER="${GUEST_RUSTC:-/home/agent/.rustup/toolchains/1.90.0-x86_64-unknown-linux-gnu/bin/rustc}"
"$GUEST_COMPILER" --edition 2021 -C opt-level=3 -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf -C link-arg=-Tguests/link.ld -C link-arg=--build-id=none "$DEST/main.rs" -o "$DEST/raw.elf" >"$DEST/guest-build.log" 2>&1
target/release/normalize "$DEST/raw.elf" "$DEST/guest.elf"
cmp "$DEST/guest.elf" guests/keccak-f1600.elf
rustc --edition 2021 -O -C panic=abort artifacts/verify-growth/recovery-a/keccak/native-run.rs --extern mvm=target/release/libmvm.rlib -L dependency=target/release/deps -o target/keccak-native-d
mkdir -p artifacts/reference-rv64i/tools
export RV64_QEMU="${RV64_QEMU:-$(command -v qemu-system-riscv64)}"
python3 artifacts/verify-growth-d/keccak/basis-s6/measure-fresh.py --elf "$DEST/guest.elf" --source "$DEST/main.rs" --seeds "$D/seeds.json" --out "$DEST/counts" --qemu
if [[ "${2:-}" != --source-counts-only ]]; then
  python3 scripts/reference-fips.py --out "$DEST/fips.json"
  cargo test --release --offline --locked -p mvm --test workloads --test workloads_fuzz >"$DEST/workloads.log" 2>&1
  bash scripts/selfcheck.sh >"$DEST/selfcheck.log" 2>&1
  python3 scripts/check-current-binding.py --out "$DEST/current-binding" >"$DEST/current-binding.log" 2>&1
  python3 "$D/proof-resources.py" "$PWD/$DEST/native" "$DEST/guest.elf"
fi
echo 'KECCAK_S9_REPLAY_PASS retired=4712 strict4096fit=FAIL universal_feasibility=UNKNOWN'
