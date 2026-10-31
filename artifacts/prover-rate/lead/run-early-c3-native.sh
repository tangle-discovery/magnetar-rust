#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
if test "$#" -ne 2; then
  printf '%s\n' 'usage: run-early-c3-native.sh SOURCE_COMMIT NEW_OUTPUT_DIR' >&2
  exit 2
fi
source_commit=$(git rev-parse "$1^{commit}")
out=$2
git diff --exit-code "$source_commit" -- crates Cargo.toml Cargo.lock vendor .cargo
if test -e "$out"; then
  printf '%s\n' 'Output directory must be new' >&2
  exit 2
fi
mkdir -p "$out"
export PATH="/opt/cache/cargo/bin:$PATH"
export MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8
unset RUSTC_WRAPPER
# Stop here on a failed fresh build: old CLI files cannot earn native passes.
cargo build --release --offline --locked > "$out/build.log" 2>&1
cargo test --release --offline --locked -p mprove --lib c3::tests:: > "$out/c3-tests.log" 2>&1
bash scripts/selfcheck.sh > "$out/selfcheck.log" 2>&1
python3 artifacts/prover-rate/algebra/repair_order.py > "$out/source-order.log" 2>&1
python3 artifacts/prover-rate/early-commitment-validation/make-honest.py --source-ref "$source_commit" --out "$out/honest" > "$out/honest.log" 2>&1
python3 artifacts/prover-rate/early-commitment-validation/probe.py --mode candidate --source-ref "$source_commit" --bundle "$out/honest" --verifier target/release/magnetar-verify --out "$out/prefix" --sweep > "$out/prefix.log" 2>&1
python3 artifacts/prover-rate/lead/freeze.py --source "$source_commit" > "$out/freeze.json"
printf '%s\n' EARLY_C3_NATIVE_CHECKS_PASS
