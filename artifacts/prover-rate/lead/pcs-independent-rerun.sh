#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# This calibration deliberately targets the PCS-only checkpoint, with the
# incumbent C3 caller. A later complete C3 repair needs its own fresh bundle.
python3 - <<'PY'
import hashlib
from pathlib import Path
expected = {
    'crates/mprove/src/pcs.rs': '1f6cd4b1c97e9d5cae17a8c8e4456c146eac347a25c1cb6d36b6c1c29d0a7969',
    'crates/mprove/src/c3.rs': '5db99ebd34ee1b74d6086040ad6896ae290a8c2a28294a89e28bbdad16e210a6',
}
for path, digest in expected.items():
    if hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
        raise SystemExit('Wrong source for PCS-only calibration: ' + path)
PY
export PATH="/opt/cache/cargo/bin:$PATH"
export MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8
unset RUSTC_WRAPPER
out=artifacts/prover-rate/lead/pcs-independent-rerun
mkdir -p "$out"
cargo build --release --offline --locked > "$out/build.log" 2>&1
cargo test --release --offline --locked -p mprove --lib pcs::tests:: > "$out/tests.log" 2>&1
bash scripts/selfcheck.sh > "$out/selfcheck.log" 2>&1
python3 artifacts/prover-rate/pcs/repair-source-check.py > "$out/source.log"
set +e
python3 artifacts/prover-rate/lead/prefix-marker-probe.py --verifier target/release/magnetar-verify --out "$out/prefix" > "$out/prefix.log" 2>&1
probe_exit=$?
set -e
test "$probe_exit" -eq 1
python3 - "$out" <<'PY'
import json
import sys
from pathlib import Path
out = Path(sys.argv[1])
report = json.loads((out / 'prefix/report.json').read_text())
cases = {r['case']: r for r in report['receipts']}
assert cases['honest']['exit'] == 0
assert cases['mosaic-root']['exit'] == 1
assert cases['mosaic-root']['observed_completed_vs_marker']
assert cases['coordinated-key-identity']['exit'] == 0
assert 'PASS=14 FAIL=0 SKIP=0' in (out / 'selfcheck.log').read_text()
assert '5 passed; 0 failed' in (out / 'tests.log').read_text()
assert 'degraded_rejected=5' in (out / 'source.log').read_text()
print('PCS_COMPATIBILITY_CHECKED_EARLY_C3_BINDING_STILL_OPEN')
PY
