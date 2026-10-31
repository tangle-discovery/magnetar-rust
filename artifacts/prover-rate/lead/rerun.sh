#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/../../.."
export PATH="/opt/cache/cargo/bin:$PATH"
unset RUSTC_WRAPPER
cargo build --release --offline --locked > artifacts/prover-rate/lead/build-direct.log 2>&1
bash scripts/selfcheck.sh > artifacts/prover-rate/lead/selfcheck.log 2>&1
python3 artifacts/prover-rate/lead/freeze.py > artifacts/prover-rate/lead/freeze.json
python3 - <<'PY'
import json
from pathlib import Path
p = json.loads(Path('artifacts/prover-rate/lead/freeze.json').read_text())
assert p['source']['exit'] == 0 and p['ancestor']['exit'] == 0
assert p['claims']['total'] == 40 and p['claims']['required'] == 36
assert len(p['binaries']) == 4
s = Path('artifacts/prover-rate/lead/selfcheck.log').read_text()
assert 'PASS=14 FAIL=0 SKIP=0' in s
print('BASELINE_BUILD_SELFCHECK_OK; required claims remain unassessed; true-trace profile pending')
PY
