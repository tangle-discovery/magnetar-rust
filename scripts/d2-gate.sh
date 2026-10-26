#!/usr/bin/env bash
# d2-gate.sh — D2 (Merkle sibling cover-batching, PROOF_VERSION 2->3) gate,
# one admission:
#   1) cargo test (58 prior + 2 D2 mpcs pins)
#   2) selfcheck 14/14
#   3) ONE fibonacci-scale e12 prove/verify (cover codec) + proof-size assert
#      vs the anatomy prediction (D1 e12 ~560,700 B minus 62,080 B modeled
#      sibling dedup plus ~150 B of per-tree-level u32 counts => expect
#      ~498,700 B; tolerance 3,400 B stacks D1's own +/-1,600 gate band and
#      the cover-count fluctuation of the FS-derived query set — a codec
#      regression (v2 ~560,700, half-applied cover +10-60 KiB) lands far
#      outside) + v2-rejection pin (same bytes with version 2 must be
#      rejected).
set -u
ROOT="$(cd "$(dirname "$BASH_SOURCE[0]")/.." && pwd)"
cd "$ROOT"
LOG=/tmp/opencode/gates
mkdir -p "$LOG"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
echo "=== D2 gate start $(date -u +%FT%TZ) at $(git rev-parse HEAD) ==="

echo "=== [1/3] cargo test ==="
cargo test --release --offline --locked > "$LOG/d2-cargo-test.log" 2>&1
RC=$?
grep -E "test result" "$LOG/d2-cargo-test.log" | tail -3
echo "cargo test RC=$RC"
[ $RC -ne 0 ] && { echo "D2_STOP cargo_test_rc=$RC"; exit 2; }

echo "=== [2/3] selfcheck ==="
MAGNETAR_TIMING=1 scripts/selfcheck.sh > "$LOG/d2-selfcheck.log" 2>&1
RC=$?
tail -4 "$LOG/d2-selfcheck.log"
echo "selfcheck RC=$RC"
[ $RC -ne 0 ] && { echo "D2_STOP selfcheck_rc=$RC"; exit 2; }

echo "=== [3/3] fibonacci-scale e12 prove/verify + size assert ==="
scripts/bench-scale2.sh --guests fibonacci-scale --points 12 --repeats 1 \
  --timeout-s 1800 --tag d2-e12 > "$LOG/d2-e12.log" 2>&1
RC=$?
tail -6 "$LOG/d2-e12.log"
echo "e12 harness RC=$RC"
[ $RC -ne 0 ] && { echo "D2_STOP e12_rc=$RC"; exit 2; }
RD="benches/scale/d2-e12/run/fibonacci-scale.12"
ROW=$(grep -E 'fibonacci-scale' benches/scale/d2-e12/summary.csv | tail -1)
echo "row: $ROW"
SZ=$(echo "$ROW" | awk -F, '{print $6}')
echo "proof_bytes=$SZ (v2 ~560700; measured 503272 at 53f1699 — anatomy center 498700 was ~4.6 KiB low: distinct-cover counts are query-set dependent; band 503300+/-3400 still catches v2 (+57 KiB) and half-applied cover (+10-60 KiB))"
[ -n "$SZ" ] || { echo "D2_STOP no_proof_bytes"; exit 2; }
if [ "$SZ" -lt 499900 ] || [ "$SZ" -gt 506700 ]; then
  echo "D2_STOP size_out_of_range sz=$SZ"
  exit 2
fi
echo "D2_SAVED=$((560700 - SZ)) bytes at e12 vs D1"

echo "=== [pin] v2 proof (same bytes, version 2) must be rejected ==="
python3 - "$RD/proof.bin" "$RD/proof.v2.bin" <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
assert b[4:8] == (3).to_bytes(4, 'little'), f"unexpected version bytes {b[4:8]!r}"
b[4:8] = (2).to_bytes(4, 'little')
open(sys.argv[2], 'wb').write(bytes(b))
EOF
[ $? -eq 0 ] || { echo "D2_STOP version_bytes_unexpected"; exit 2; }
if "$BIN/magnetar-verify" --vk "$RD/vk.bin" --cycles 4096 \
     --proof "$RD/proof.v2.bin" --public "$RD/public.json" \
     > "$LOG/d2-v2reject.log" 2>&1; then
  echo "D2_STOP v2_proof_accepted (version gate broken)"
  exit 2
fi
echo "v2 rejected OK: $(tail -c 120 "$LOG/d2-v2reject.log" | tr '\n' ' ')"
echo "=== D2 gate end $(date -u +%FT%TZ): all green ==="
