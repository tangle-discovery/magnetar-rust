#!/bin/bash
cd "$(git rev-parse --show-toplevel)"
export CARGO_TARGET_DIR=$PWD/target
cargo build --release --offline --locked 2>&1 | tail -1
P=target/release/magnetar-prove; V=target/release/magnetar-verify
F=0
for g in fibonacci hot-cell-increment stream-copy pointer-chase binary-search radix-sort-u64 lz4-decode varint-decode sha256 keccak-f1600 sha256-merkle-path erc20-transfer erc20-transfer-from erc20-mixed-block evm-erc20-transfer; do
  for c in 64 256 1024 4096; do
    rm -rf /tmp/sw && mkdir -p /tmp/sw
    head -c 32 /dev/urandom > /tmp/sw/in.bin
    timeout 120 $P --program guests/$g.elf --input /tmp/sw/in.bin --cycles $c --proof /tmp/sw/p.bin --public /tmp/sw/pub.json >/tmp/sw/out.txt 2>/tmp/sw/err.txt
    rc=$?
    if [ $rc -ne 0 ]; then echo "CRASH $g cycles=$c rc=$rc out=$(cat /tmp/sw/out.txt) err=$(cat /tmp/sw/err.txt)"; F=$((F+1)); fi
  done
done
echo "SWEEP-DONE fails=$F"
