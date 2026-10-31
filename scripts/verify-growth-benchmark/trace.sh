#!/usr/bin/env bash
# Compile a standalone benchmark observer against the exact release mvm.
set -euo pipefail
TASK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$TASK_ROOT"
TRACE_TARGET="${CARGO_TARGET_DIR:-target}/release"
rustc --edition=2021 -O -C panic=abort scripts/verify-growth-benchmark/trace_count.rs \
  --extern "mvm=$TRACE_TARGET/libmvm.rlib" -L "dependency=$TRACE_TARGET/deps" \
  -o "$TRACE_TARGET/verify-growth-trace-count"
exec "$TRACE_TARGET/verify-growth-trace-count" "$@"
