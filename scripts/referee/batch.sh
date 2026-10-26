#!/bin/bash
# referee batch: preprocess + prove + verify all 15 manifest guests at --cycles 4096.
# caches into $OUT so mutation attacks can re-run cheaply. Prints one CSV line per guest.
set -u
SRC=${SRC:-/tmp/opencode/rc7}
T=$CARGO_TARGET_DIR/release
OUT=${OUT:-/tmp/opencode/work/batch}
CY=${CY:-4096}
mkdir -p "$OUT/jail"
cd "$OUT/jail"   # verifier runs from a dir with no program files
guests="fibonacci hot-cell-increment stream-copy pointer-chase binary-search radix-sort-u64 lz4-decode varint-decode sha256 keccak-f1600 sha256-merkle-path erc20-transfer erc20-transfer-from erc20-mixed-block evm-erc20-transfer"
echo "guest,preprocess_s,prove_s,verify_ms,vk_bytes,proof_bytes,exit" | tee "$OUT/batch.csv"
for g in $guests; do
  prog="$SRC/guests/$g.elf"
  seed="$OUT/seed-$g.bin"
  [ -f "$seed" ] || head -c 32 /dev/urandom > "$seed"
  t0=$(date +%s.%N)
  "$T/magnetar-preprocess" --program "$prog" --vk "$OUT/vk-$g.bin" || { echo "$g,PREPROCESS-FAIL,,,,-,1" | tee -a "$OUT/batch.csv"; continue; }
  t1=$(date +%s.%N)
  "$T/magnetar-prove" --program "$prog" --input "$seed" --cycles "$CY" --proof "$OUT/proof-$g.bin" --public "$OUT/pub-$g.json" || { echo "$g,PROVE-FAIL,,,,-,1" | tee -a "$OUT/batch.csv"; continue; }
  t2=$(date +%s.%N)
  "$T/magnetar-verify" --vk "$OUT/vk-$g.bin" --cycles "$CY" --proof "$OUT/proof-$g.bin" --public "$OUT/pub-$g.json"
  ve=$?
  t3=$(date +%s.%N)
  vk=$(stat -c%s "$OUT/vk-$g.bin"); pf=$(stat -c%s "$OUT/proof-$g.bin")
  awk -v g="$g" -v a="$t0" -v b="$t1" -v c="$t2" -v d="$t3" -v vk="$vk" -v pf="$pf" -v e="$ve" \
    'BEGIN{printf "%s,%.2f,%.2f,%.0f,%d,%d,%d\n",g,b-a,c-b,(d-c)*1000,vk,pf,e}' | tee -a "$OUT/batch.csv"
done
