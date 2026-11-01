#!/usr/bin/env bash
# Restore the exact source object and reverify retained small/large bytes only.
set -euo pipefail
cd "$(dirname "$0")/../../.."
task_repo=$PWD
task_artifacts=$task_repo/artifacts/proof-size/accounting-current-j
if [[ -z ${ACCOUNTING_SOURCE_ROOT:-} ]]; then
  export ACCOUNTING_SOURCE_ROOT=$task_repo/work/accounting-current-source
  if [[ ! -d $ACCOUNTING_SOURCE_ROOT ]]; then
    git fetch "$task_artifacts/source.bundle" HEAD
    mkdir -p "$task_repo/work"
    git worktree add --detach "$ACCOUNTING_SOURCE_ROOT" e14f523c8ff03f959c0762224bd338829e1e5637
  fi
fi
export PATH=/nix/profile/bin:$PATH
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
(cd "$ACCOUNTING_SOURCE_ROOT" && cargo build --release --offline --locked)
rustc --edition=2021 -O -C panic=abort "$task_artifacts/decode.rs" \
  --extern mprove="$ACCOUNTING_SOURCE_ROOT/target/release/libmprove.rlib" \
  --extern mpcs="$ACCOUNTING_SOURCE_ROOT/target/release/libmpcs.rlib" \
  -L dependency="$ACCOUNTING_SOURCE_ROOT/target/release/deps" -o "$task_artifacts/decode-recheck"
ACCOUNTING_DECODER="$task_artifacts/decode-recheck" python3 "$task_artifacts/recheck.py"
python3 "$task_artifacts/summarize.py"
