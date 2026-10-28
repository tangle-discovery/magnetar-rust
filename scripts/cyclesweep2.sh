#!/bin/bash
cd "$(git rev-parse --show-toplevel)"
export CARGO_TARGET_DIR=$PWD/target
cargo build --release --offline --locked >/dev/null 2>&1
P=target/release/magnetar-prove
F=0; N=0
for elf in benches/verdict-hunt/corpus/*.elf guests/fresh/*.elf guests/scale/*.elf; do
  [ -f "$elf" ] || continue
  for c in 32 128 1024 4096; do
    rm -rf /tmp/sw2 && mkdir -p /tmp/sw2
    head -c 32 /dev/urandom > /tmp/sw2/in.bin
    timeout 180 "$P" --program "$elf" --input /tmp/sw2/in.bin --cycles "$c" --proof /tmp/sw2/p.bin --public /tmp/sw2/pub.json >/tmp/sw2/out.txt 2>/tmp/sw2/err.txt
    rc=$?; N=$((N+1))
    if [ $rc -ne 0 ]; then echo "CRASH $elf cycles=$c rc=$rc out=[$(cat /tmp/sw2/out.txt)] err=[$(cat /tmp/sw2/err.txt)]"; F=$((F+1)); fi
  done
done
echo "SWEEP2-DONE n=$N fails=$F"
