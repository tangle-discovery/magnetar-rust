#!/usr/bin/env bash
# stability-battery.sh — randomized-input prove+verify sweep over the 15 manifest
# guests at check scale, to bound the hidden-probe nondeterminism seen at 09:04Z
# (rc105 passed 08:48Z, failed 09:04Z, same commit). Runs niced and throttled so
# it does not itself saturate the box. Stops and records the first failure.
set -u
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
W=/tmp/opencode/stability
mkdir -p "$W"
LOG=/tmp/opencode/stability.log
ITERS="${ITERS:-20}"
GUESTS=(fibonacci hot-cell-increment stream-copy pointer-chase binary-search radix-sort-u64 lz4-decode varint-decode sha256 keccak-f1600 sha256-merkle-path erc20-transfer erc20-transfer-from erc20-mixed-block evm-erc20-transfer)
echo "=== stability battery start $(date -u +%FT%TZ) iters=$ITERS threads=${MAGNETAR_THREADS:-4} load=$(cut -d' ' -f1 /proc/loadavg)" | tee -a "$LOG"
for g in "${GUESTS[@]}"; do
  nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-preprocess" --program "guests/$g.elf" --vk "$W/vk_$g.bin" >>"$LOG" 2>&1 || { echo "PREPROCESS FAIL $g" | tee -a "$LOG"; exit 2; }
done
fail=0
for i in $(seq 1 "$ITERS"); do
  head -c 32 /dev/urandom > "$W/seed.bin"
  S=$(od -An -tx1 -v "$W/seed.bin" | tr -d ' \n')
  for g in "${GUESTS[@]}"; do
    if ! nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-prove" --program "guests/$g.elf" --input "$W/seed.bin" --cycles 4096 --proof "$W/p.bin" --public "$W/pub.json" >>"$LOG" 2>&1; then
      echo "PROVE FAIL iter=$i guest=$g seed=$S" | tee -a "$LOG"; fail=1; break 2
    fi
    if ! nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-verify" --vk "$W/vk_$g.bin" --cycles 4096 --proof "$W/p.bin" --public "$W/pub.json" >>"$LOG" 2>&1; then
      echo "VERIFY FAIL iter=$i guest=$g seed=$S" | tee -a "$LOG"; fail=1; break 2
    fi
  done
  echo "iter $i green (15/15) load=$(cut -d' ' -f1 /proc/loadavg)" | tee -a "$LOG"
done
echo "=== stability battery done fail=$fail $(date -u +%FT%TZ)" | tee -a "$LOG"
exit $fail
