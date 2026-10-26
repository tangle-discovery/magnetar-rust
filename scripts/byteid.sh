#!/usr/bin/env bash
# byteid.sh — byte-identity harness (s9): preprocess+prove+verify the 15
# manifest guests at 4096 cycles plus fibonacci-scale/sha256-scale e12 with
# a FIXED seed, sha256 vk/proof/public into the given list file.
# Usage: byteid.sh <out.sha>
# WARNING: sandbox placements produce different digests at the same commit; byte-identity receipts are native-Beelink-only (s39).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT="$1"
W=/tmp/opencode/byteid
mkdir -p "$W"
SEED=9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4
printf '%s' "$SEED" > "$W/seed.hex"
python3 - "$W/seed.hex" "$W/seed.bin" <<'EOF'
import sys
h=open(sys.argv[1]).read().strip()
open(sys.argv[2],'wb').write(bytes.fromhex(h))
EOF
: > "$OUT"
GUESTS=(fibonacci hot-cell-increment stream-copy pointer-chase binary-search radix-sort-u64 lz4-decode varint-decode sha256 keccak-f1600 sha256-merkle-path erc20-transfer erc20-transfer-from erc20-mixed-block evm-erc20-transfer)
for g in "${GUESTS[@]}"; do
  P="$W/$g"
  nice -n 10 env MAGNETAR_THREADS=6 "$BIN/magnetar-preprocess" --program "guests/$g.elf" --vk "$P.vk.bin" >/dev/null 2>&1 || { echo "PREPROCESS FAIL $g"; exit 2; }
  nice -n 10 env MAGNETAR_THREADS=6 "$BIN/magnetar-prove" --program "guests/$g.elf" --input "$W/seed.bin" --cycles 4096 --proof "$P.proof.bin" --public "$P.public.json" >/dev/null 2>&1 || { echo "PROVE FAIL $g"; exit 2; }
  nice -n 10 "$BIN/magnetar-verify" --vk "$P.vk.bin" --cycles 4096 --proof "$P.proof.bin" --public "$P.public.json" >/dev/null 2>&1 || { echo "VERIFY FAIL $g"; exit 2; }
  printf '%s %s vk %s\n' "$(sha256sum "$P.vk.bin" | cut -c1-64)" "$g" "" >> /dev/null
  {
    echo "# $g"
    sha256sum "$P.vk.bin" "$P.proof.bin" "$P.public.json" | awk -v g="$g" '{print $1" "g" "$2}'
  } >> "$OUT"
done
# scale e12 rows (fibonacci-scale, sha256-scale)
for g in fibonacci-scale sha256-scale; do
  P="$W/$g"
  nice -n 10 env MAGNETAR_THREADS=6 "$BIN/magnetar-preprocess" --program "guests/scale/bin/$g.e12.elf" --vk "$P.vk.bin" >/dev/null 2>&1 || { echo "PREPROCESS FAIL $g"; exit 2; }
  nice -n 10 env MAGNETAR_THREADS=6 "$BIN/magnetar-prove" --program "guests/scale/bin/$g.e12.elf" --input "$W/seed.bin" --cycles 4096 --proof "$P.proof.bin" --public "$P.public.json" >/dev/null 2>&1 || { echo "PROVE FAIL $g"; exit 2; }
  nice -n 10 "$BIN/magnetar-verify" --vk "$P.vk.bin" --cycles 4096 --proof "$P.proof.bin" --public "$P.public.json" >/dev/null 2>&1 || { echo "VERIFY FAIL $g"; exit 2; }
  {
    echo "# $g e12"
    sha256sum "$P.vk.bin" "$P.proof.bin" "$P.public.json" | awk -v g="$g" '{print $1" "g" "$2}'
  } >> "$OUT"
done
echo "byteid rows: $(grep -c '^[0-9a-f]' "$OUT")"
