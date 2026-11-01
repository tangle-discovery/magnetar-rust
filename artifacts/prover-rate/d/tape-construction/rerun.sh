#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
cd "$ROOT"
EVIDENCE="$ROOT/artifacts/prover-rate/d/tape-construction"
DEST="${1:?usage: rerun.sh FRESH_OUTPUT_DIRECTORY}"
mkdir "$DEST"
DEST="$(cd "$DEST" && pwd)"
export PATH="${CARGO_HOME:-/home/agent/.cargo}/bin:$PATH"
export TAPE_TARGET_DIR="${TAPE_TARGET_DIR:-$ROOT/target-tape-rerun}"
export CARGO_TARGET_DIR="$TAPE_TARGET_DIR"
export MAGNETAR_THREADS=4
unset RUSTC_WRAPPER
run_gate() {
  local tape_gate_name="$1"; shift
  python3 - "$DEST/$tape_gate_name.command.json" "$@" <<'PY'
import json,sys
open(sys.argv[1],'w').write(json.dumps(sys.argv[2:])+'\n')
PY
  "$@" > "$DEST/$tape_gate_name.log" 2>&1
}
run_gate build cargo build --release --offline --locked
run_gate differential cargo test --release --offline --locked -p mprove tape_construction -- --nocapture
run_gate tape-scenarios cargo test --release --offline --locked -p mprove tape_stage -- --nocapture
run_gate degree cargo test --release --offline --locked -p mprove tape_round_degree -- --nocapture
run_gate selfcheck bash scripts/selfcheck.sh
run_gate current-binding python3 scripts/check-current-binding.py --out "$DEST/current-binding"
run_gate probe-compile rustc --edition=2021 -C opt-level=3 -C panic=abort -L "dependency=$TAPE_TARGET_DIR/release/deps" --extern "mprove=$TAPE_TARGET_DIR/release/libmprove.rlib" --extern "mfield=$TAPE_TARGET_DIR/release/libmfield.rlib" "$EVIDENCE/rejection_probe.rs" -o "$DEST/rejection-probe"
export TAPE_REJECTION_PROBE="$DEST/rejection-probe"
run_gate native python3 "$EVIDENCE/native_scenarios.py" "$DEST/native"
printf 'TAPE_CONSTRUCTION_REPRODUCTION_PASS\n'
