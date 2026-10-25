#!/usr/bin/env bash
# warm4-job.sh — consolidated validation + warm ladder (owner: s8
# verify-lagfold). HARDENED per supervisor finding 2026-10-25: the process
# exit code MUST equal the battery verdict — pins failures and any rung
# failure propagate (no trailing echo resetting $?); the pins stage runs
# under `set -e` and the ladder stage is exec'd (its own rc becomes ours).
set -u
echo "== pins at HEAD"
cargo test --release --offline --locked -p mpcs lag_ 2>&1 | grep -E "test result|^test |panicked" | head -12
PIPES=("${PIPESTATUS[0]}")
cargo test --release --offline --locked -p mpcs invert_slice_chunked 2>&1 | grep -E "test result" | head -2
PIPES+=("${PIPESTATUS[0]}")
for rc in "${PIPES[@]}"; do
  if [ "$rc" != 0 ]; then
    echo "WARM4-JOB FAIL: pins stage rc=$rc"
    exit "$rc"
  fi
done
echo "EVIDENCE pins green (lag_ suite + invert_slice_chunked)"
echo "== warm ladder both shapes at HEAD (exec: verdict propagates)"
exec bash scripts/verify-warm.sh \
  fibonacci-scale/e12 fibonacci-scale/e16 fibonacci-scale/e18 fibonacci-scale/e20 \
  stream-copy-scale/e12 stream-copy-scale/e20 \
  tapeflood-scale/e12 tapeflood-scale/e14 tapeflood-scale/e16
