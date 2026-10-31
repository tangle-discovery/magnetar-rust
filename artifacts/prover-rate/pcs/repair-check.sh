#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export MAGNETAR_THREADS="${MAGNETAR_THREADS:-8}"
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-8}"
unset RUSTC_WRAPPER
cargo build --release --offline --locked > artifacts/prover-rate/pcs/repair-build-final.log 2>&1
cargo test --release --offline --locked -p mprove --lib pcs::tests:: > artifacts/prover-rate/pcs/repair-pcs-tests.log 2>&1
bash scripts/selfcheck.sh > artifacts/prover-rate/pcs/repair-selfcheck-final.log 2>&1
python3 artifacts/prover-rate/pcs/repair-source-check.py > artifacts/prover-rate/pcs/repair-source-check.log
printf '%s\n' PCS_REPAIR_CHECKS_PASS
