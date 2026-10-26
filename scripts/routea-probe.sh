#!/usr/bin/env bash
# routea-probe.sh — dump the mpcs test-target compile error verbatim (s10).
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cargo test --release --offline --locked -p mpcs tensor_ --no-run 2>&1 | tail -60
echo "PROBE_RC=${PIPESTATUS[0]}"
exit 0
