#!/usr/bin/env bash
# Reproducible native stage accounting; retains raw receipts and rejects incomplete logs.
# Default: headline guests, flag 4096, three reps. Exact T requires --expect-log2-t.
# Example: bash benches/stage-profile.sh . --guest guests/scale/bin/fibonacci-scale.e20.elf \
#   --cycles 1048576 --expect-log2-t 20 --reps 1 --out /absolute/receipt-dir
set -euo pipefail
REPO="${1:-${MAGNETAR_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}}"
if [ $# -gt 0 ]; then shift; fi
REPO="$(cd "$REPO" && pwd)"
exec python3 "$REPO/benches/stage-profile.py" run --repo "$REPO" "$@"
