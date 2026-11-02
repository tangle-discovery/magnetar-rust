#!/usr/bin/env bash
# time-prove.sh — one prove with core-time per cycle (user+sys CPU over the
# requested cycles), the way the check's ladder reads it. Usage:
#   scripts/time-prove.sh <guest.elf> <cycles> <out-dir> [seed-file]
# Prints: PROVE_TIME guest=<name> cycles=<N> elapsed_s=<e> cpu_s=<u+s> core_us_per_cycle=<c> proof_bytes=<b>
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${MAGNETAR_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release}"
prog="$1"; cy="$2"; out="$3"; seed="${4:-}"
mkdir -p "$out"
if [ -z "$seed" ]; then seed="$out/seed.bin"; head -c 32 /dev/zero > "$seed"; fi
TIMEFORMAT='%R %U %S'
t=$( { time "$BIN/magnetar-prove" --program "$prog" --input "$seed" --cycles "$cy" --proof "$out/proof.bin" --public "$out/public.json" >"$out/prove.log" 2>&1; } 2>&1 )
rc=$?
[ "$rc" -eq 0 ] || { echo "PROVE_FAIL rc=$rc"; tail -3 "$out/prove.log"; exit 1; }
read -r real user sys <<<"$t"
bytes=$(stat -c%s "$out/proof.bin")
awk -v g="$(basename "$prog" .elf)" -v cy="$cy" -v r="$real" -v u="$user" -v s="$sys" -v b="$bytes" \
  'BEGIN{cpu=u+s; printf "PROVE_TIME guest=%s cycles=%d elapsed_s=%.2f cpu_s=%.2f core_us_per_cycle=%.1f proof_bytes=%d\n", g, cy, r, cpu, cpu*1e6/cy, b}'
