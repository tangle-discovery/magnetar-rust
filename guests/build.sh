#!/usr/bin/env bash
# magnetar guests: build all 15 workloads.
#   rustc (riscv64imac, opt-level=z) -> staged ELF -> normalize -> guests/bin/<name>.elf
#   then run the host-side workload tests (reference interpreter vs the
#   independent expected-output spec in guests/tests/workloads.rs).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
STAGE="$TARGET_DIR/guests-stage"
NORM="$TARGET_DIR/release/normalize"
RVRUN="$TARGET_DIR/release/rvrun"

GUESTS=(
  fibonacci
  hot-cell-increment
  stream-copy
  pointer-chase
  binary-search
  radix-sort-u64
  lz4-decode
  varint-decode
  sha256
  keccak-f1600
  sha256-merkle-path
  erc20-transfer
  erc20-transfer-from
  erc20-mixed-block
  evm-erc20-transfer
)
# Non-manifest regression guests are opt-in (the default build stays the
# 15-guest manifest): the tape-flood family drives the tape stage's
# output-length axis (lq 13/14; green since the 2026-10-22 fix).
# tape-flood-64k is NOT built by default (declared gap
# tape-output-length-ceiling: its G block OOMs the 16 GiB cgroup).
#   EXTRA_GUESTS="tape-flood tape-flood-16k" bash guests/build.sh
for g in ${EXTRA_GUESTS:-}; do
  GUESTS+=("$g")
done

mkdir -p "$STAGE" guests/bin

echo "== building normalize =="
cargo build -p normalize --release

for name in "${GUESTS[@]}"; do
  src="guests/src/$name/main.rs"
  if [[ ! -f "$src" ]]; then
    echo "guests: MISSING source $src" >&2
    exit 1
  fi
  echo "== guest $name =="
  # Keccak's public iota pool uses a guest-local data layout. Other guests
  # retain the shared link script and their existing addresses.
  link_script="$ROOT/guests/link.ld"
  if [[ "$name" == keccak-f1600 && -f "$ROOT/guests/src/$name/link.ld" ]]; then
    link_script="$ROOT/guests/src/$name/link.ld"
  fi
  rustc --edition 2021 \
    -C opt-level=3 \
    -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb \
    -C panic=abort \
    -C code-model=small \
    --target riscv64imac-unknown-none-elf \
    -C link-arg=-T"$link_script" \
    -C link-arg=--build-id=none \
    "$src" \
    -o "$STAGE/$name.raw.elf"
  "$NORM" "$STAGE/$name.raw.elf" "guests/bin/$name.elf"
  # also publish at guests/<name>.elf: the commission's magnetar.json
  # manifest example uses that path, so both spellings resolve
  cp -f "guests/bin/$name.elf" "guests/$name.elf"
done

echo "== workload tests (reference interpreter vs independent spec) =="
cargo test -p normalize --release --test interp_workloads

if [[ -f "crates/mvm/tests/workloads.rs" ]] && grep -q 'pub fn run' crates/mvm/src/interp.rs 2>/dev/null; then
  echo "== workload tests (mvm loader+interpreter) =="
  cargo test -p mvm --release --test workloads
fi

echo "== all guests built and verified =="
