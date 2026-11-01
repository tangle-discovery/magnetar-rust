#!/usr/bin/env bash
set -euo pipefail
# From repo root. Creates a detached check worktree only if none was supplied.
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
export MAGNETAR_THREADS=2
retained=${1:-../retained-check}
if ! test -d "$retained/.git" && ! test -f "$retained/.git"; then
  git worktree add --detach "$retained" 3ddd1e1970d409f3d807eaa2a67f301c0d675061
fi
cargo test --release --offline --locked -p mprove --test fetch_consumer -- --nocapture
python3 artifacts/prover-rate/d/fetch-s12/run-recursive-check.py "$retained"
python3 artifacts/prover-rate/d/fetch-s12/run-old-six.py "$retained" target/fetch-old-six-rerun
