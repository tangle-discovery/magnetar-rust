#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
source artifacts/verify-growth/growth-cost/repair/environment.sh
cargo test --release -p msumcheck -p mspartan --offline --locked
cargo test --release -p msumcheck -p mspartan --examples --offline --locked
if [[ ${1:-} == --focused ]]; then
    echo SPARTAN_SUMCHECK_FOCUSED_REPAIR_PASS
    exit 0
fi
cargo build --release --offline --locked
bash scripts/selfcheck.sh
# Fresh C3 controls are run by attack_ladder.py; failing integration gates
# never fall through and never print a fabricated pass marker.
python3 artifacts/verify-growth/growth-cost/repair/attack_ladder.py
