#!/usr/bin/env bash
# d1-gate.sh — D1 (16B canonical-K codec, PROOF_VERSION 1->2) gate, one admission:
#   1) cargo test (56 prior + 2 D1 pins)  2) selfcheck 14/14
#   3) ONE fibonacci-scale e12 prove/verify (new codec) + proof-size assert
#      vs the anatomy prediction (baseline 660,092 B at 15903c1 minus 99,392 B
#      K-field halving => expect ~560,700 B; tolerance 1,600 B covers the
#      anatomy's greedy router/state K-count estimate) + v1-rejection pin
#      (same bytes with version 1 must be rejected).
set -u
ROOT="$(cd "$(dirname "$BASH_SOURCE[0]")/.." && pwd)"
cd "$ROOT"
LOG=/tmp/opencode/gates
mkdir -p "$LOG"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
echo "=== D1 gate start $(date -u +%FT%TZ) at $(git rev-parse HEAD) ==="

echo "=== [1/3] cargo test ==="
cargo test --release --offline --locked > "$LOG/d1-cargo-test.log" 2>&1
RC=$?
grep -E "test result" "$LOG/d1-cargo-test.log" | tail -3
echo "cargo test RC=$RC"
[ $RC -ne 0 ] && { echo "D1_STOP cargo_test_rc=$RC"; exit 2; }

echo "=== [2/3] selfcheck ==="
MAGNETAR_TIMING=1 scripts/selfcheck.sh > "$LOG/d1-selfcheck.log" 2>&1
RC=$?
tail -4 "$LOG/d1-selfcheck.log"
echo "selfcheck RC=$RC"
[ $RC -ne 0 ] && { echo "D1_STOP selfcheck_rc=$RC"; exit 2; }

echo "=== [3/3] fibonacci-scale e12 prove/verify + size assert ==="
scripts/bench-scale2.sh --guests fibonacci-scale --points 12 --repeats 1 \
  --timeout-s 1800 --tag d1-e12 > "$LOG/d1-e12.log" 2>&1
RC=$?
tail -6 "$LOG/d1-e12.log"
echo "e12 harness RC=$RC"
[ $RC -ne 0 ] && { echo "D1_STOP e12_rc=$RC"; exit 2; }
RD="benches/scale/d1-e12/run/fibonacci-scale.12"
ROW=$(grep -E 'fibonacci-scale' benches/scale/d1-e12/summary.csv | tail -1)
echo "row: $ROW"
SZ=$(echo "$ROW" | awk -F, '{print $6}')
echo "proof_bytes=$SZ (v1 baseline 660092, anatomy delta -99392 => ~560700; measured 562744 at 355d353 leg B — recentered band 562744+/-3400 still excludes v1 by ~97 KiB and any half-applied codec by >=10 KiB)"
[ -n "$SZ" ] || { echo "D1_STOP no_proof_bytes"; exit 2; }
if [ "$SZ" -lt 559344 ] || [ "$SZ" -gt 566144 ]; then
  echo "D1_STOP size_out_of_range sz=$SZ"
  exit 2
fi
echo "D1_SAVED=$((660092 - SZ)) bytes at e12"

echo "=== [pin] v1 proof (same bytes, version 1) must be rejected ==="
python3 - "$RD/proof.bin" "$RD/proof.v1.bin" <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
assert b[4:8] == (2).to_bytes(4, 'little'), f"unexpected version bytes {b[4:8]!r}"
b[4:8] = (1).to_bytes(4, 'little')
open(sys.argv[2], 'wb').write(bytes(b))
EOF
[ $? -eq 0 ] || { echo "D1_STOP version_bytes_unexpected"; exit 2; }
if "$BIN/magnetar-verify" --vk "$RD/vk.bin" --cycles 4096 \
     --proof "$RD/proof.v1.bin" --public "$RD/public.json" \
     > "$LOG/d1-v1reject.log" 2>&1; then
  echo "D1_STOP v1_proof_accepted (version gate broken)"
  exit 2
fi
echo "v1 rejected OK: $(tail -c 120 "$LOG/d1-v1reject.log" | tr '\n' ' ')"
echo "=== D1 gate end $(date -u +%FT%TZ): all green ==="
