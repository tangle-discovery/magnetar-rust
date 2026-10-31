#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
validation_dir=artifacts/prover-rate/early-commitment-validation
export PATH="${CARGO_HOME:-/home/agent/.cargo}/bin:$PATH"
unset RUSTC_WRAPPER
validation_run=${1:-$validation_dir/rerun-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir "$validation_run"
cargo build --release --offline --locked > "$validation_run/build.log" 2>&1
bash scripts/selfcheck.sh > "$validation_run/selfcheck.log" 2>&1
python3 "$validation_dir/restore-baseline.py" > "$validation_run/restore.log"
python3 "$validation_dir/probe.py" --mode baseline \
    --source-ref 9a945f651e3b2f2e1b1e78901c497ea10b9872e5 \
    --out "$validation_run/probes" --sweep > "$validation_run/probes.log"
cat "$validation_run/probes.log"
