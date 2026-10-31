#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
source artifacts/verify-growth/route-a/env.sh
out=artifacts/verify-growth/route-a
set -x
cargo build --release --offline --locked > "$out/build.log" 2>&1
rustc --edition=2021 -O --test "$out/tensor_audit.rs" -L dependency=target/release/deps \
  --extern mfield="$(find target/release/deps -name 'libmfield-*.rlib' | head -1)" \
  --extern mpcs="$(find target/release/deps -name 'libmpcs-*.rlib' | head -1)" \
  -o "$out/tensor-audit"
"$out/tensor-audit" --nocapture --test-threads=1 > "$out/tensor.log" 2>&1
cargo test --release --offline --locked -p mpcs --lib tensor -- --test-threads=1 > "$out/inherited-tensor.log" 2>&1
cargo test --release --offline --locked -p mpcs --lib g_closed_form_matches_materialized -- --test-threads=1 > "$out/g-closed.log" 2>&1
GUEST_ELF="$PWD/guests/fibonacci.elf" GUEST_ELF2="$PWD/guests/hot-cell-increment.elf" \
  bash scripts/selfcheck.sh > "$out/selfcheck.log" 2>&1
printf 'ROUTE_A_PART_CHECKS_OK\n'
