#!/usr/bin/env bash
# check-fit D2: --cycles semantics measurement on fibonacci.
# Predictions (from code audit, see page): prove@16384 == prove@4096 bytes/T;
# verify accepts at flag 16384 and 1048576 with ~equal time; prove@64 (below
# halting) errors "guest did not halt within budget".
set -u
W="$1"; OUT="$2"; BINDIR="${CARGO_TARGET_DIR:-$W/target}/release"
PROVE="$BINDIR/magnetar-prove"; VERIFY="$BINDIR/magnetar-verify"
mkdir -p "$OUT"; cd "$OUT" || exit 1
hdr() { python3 -c "import struct,sys;b=open(sys.argv[1],'rb').read();print('log2_t=%d retired=%d len=%d'%(struct.unpack('<I',b[8:12])[0],struct.unpack('<I',b[12:16])[0],len(b)))" "$1"; }
head -c 32 /dev/urandom > seed.bin
echo "== prove @4096 =="; t0=$(date +%s.%N)
$PROVE --program "$W/guests/fibonacci.elf" --input seed.bin --cycles 4096 --proof p4096.bin --public pub.json && echo "exit0" || echo "EXIT=$?"
t1=$(date +%s.%N); python3 -c "print(f'prove4096 {$t1-$t0:.2f}s')"; hdr p4096.bin
echo "== prove @16384 (2^14; prediction: identical proof header, T=next_pow2(halt)) =="; t0=$(date +%s.%N)
$PROVE --program "$W/guests/fibonacci.elf" --input seed.bin --cycles 16384 --proof p16384.bin --public pub2.json && echo "exit0" || echo "EXIT=$?"
t1=$(date +%s.%N); python3 -c "print(f'prove16384 {$t1-$t0:.2f}s')"; hdr p16384.bin
cmp -s p4096.bin p16384.bin && echo "BYTES IDENTICAL to 4096 run" || echo "bytes DIFFER from 4096 run (see sizes: $(stat -c%s p4096.bin) vs $(stat -c%s p16384.bin))"
echo "== prove @1048576 (2^20; prediction: succeeds, T small, cost ~= 4096 + padding run) =="; t0=$(date +%s.%N)
$PROVE --program "$W/guests/fibonacci.elf" --input seed.bin --cycles 1048576 --proof p20.bin --public pub3.json && echo "exit0" || echo "EXIT=$?"
t1=$(date +%s.%N); python3 -c "print(f'prove2^20 {$t1-$t0:.2f}s')"; hdr p20.bin
echo "== prove @64 (prediction: error, guest does not halt within budget) =="
$PROVE --program "$W/guests/fibonacci.elf" --input seed.bin --cycles 64 --proof p64.bin --public pub4.json && echo "UNEXPECTED exit0" || echo "EXIT nonzero as predicted: $?"
echo "== verify flags on the 2^12 proof =="
for c in 4096 16384 1048576; do t0=$(date +%s.%N); $VERIFY --vk vk.bin --cycles $c --proof p4096.bin --public pub.json && r=ACCEPT || r=REJECT; t1=$(date +%s.%N); python3 -c "print(f'flag=$c $r {$t1-$t0:.3f}s')"; done
echo "== verify flags on the 2^20-flag proof =="
for c in 4096 1048576; do t0=$(date +%s.%N); $VERIFY --vk vk.bin --cycles $c --proof p20.bin --public pub3.json && r=ACCEPT || r=REJECT; t1=$(date +%s.%N); python3 -c "print(f'flag=$c $r {$t1-$t0:.3f}s')"; done
