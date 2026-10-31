#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="/opt/cache/cargo/bin:$PATH"
export MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8
unset RUSTC_WRAPPER
python3 artifacts/prover-rate/lead/compile-state-seam.py
cargo test --release --offline --locked -p mprove state_continuity --lib > artifacts/prover-rate/lead/state-module-tests.log 2>&1
bash scripts/selfcheck.sh > artifacts/prover-rate/lead/state-seam-selfcheck.log 2>&1
printf '%s\n' STATE_CONTINUITY_SEAM_CHECKED_C3_CALLER_STILL_PENDING
