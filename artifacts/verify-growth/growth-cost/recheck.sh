#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
source artifacts/verify-growth/growth-cost/environment.sh
cargo build --release --offline --locked
bash scripts/selfcheck.sh
bash artifacts/verify-growth/growth-cost/build_probe.sh
artifacts/verify-growth/growth-cost/probe \
 artifacts/verify-growth/growth-cost/baseline/vk.bin \
 artifacts/verify-growth/growth-cost/baseline/public.json \
 artifacts/verify-growth/growth-cost/baseline/proof.bin \
 artifacts/verify-growth/growth-cost/rechecked-mutated.bin
python3 artifacts/verify-growth/growth-cost/ledger.py
rustc --edition=2021 -C opt-level=3 -C panic=abort -L dependency=target/release/deps \
 --extern mprove=target/release/libmprove.rlib --extern mpcs=target/release/libmpcs.rlib \
 --extern mhash=target/release/libmhash.rlib artifacts/verify-growth/growth-cost/shapes.rs \
 -o artifacts/verify-growth/growth-cost/shapes
artifacts/verify-growth/growth-cost/shapes
python3 - <<'PY'
import subprocess
b='artifacts/verify-growth/growth-cost/shapes'
for n in [34,35,36]:
 r=subprocess.run([b,'domain',str(n)],capture_output=True,text=True)
 print(r.stdout,end='');print('exit',r.returncode)
 assert (r.returncode==0)==(n==34)
 if n!=34:assert 'challenge_u32 needs n >= 1' in r.stderr
print('VERIFIER_COST_AUDIT_REPRODUCED_REQUIRED_GAPS_OPEN')
PY
