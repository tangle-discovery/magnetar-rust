#!/usr/bin/env bash
# diet16v2-g56.sh — G5+G6 re-run for the DIET#16v2 battery (owner:
# prove-breadth). G1-G4 already GREEN in gate 1793026394-5e267dd84114
# (queue log: byteid 51 rows IDENTICAL vs d8fce12, cargo test rc=0
# 57 ok-lines); the first battery run aborted at G5 on a harness bug —
# this script's own assert pattern ('FAIL 0' vs the printed 'FAIL=0').
# This re-runs selfcheck with the CORRECT assert plus the G6 e18
# wave-geom disclosure, asserted per MEASUREMENT-VALIDITY RULE.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR="$ROOT/target"
fail() { echo "diet16v2-g56: FAIL at $1"; exit 1; }

echo "== G5 selfcheck at HEAD (corrected assert)"
cargo build --release --offline --locked >/tmp/g56-build.log 2>&1 || fail "build"
CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >/tmp/g56-selfcheck.log 2>&1
SRC=$?
tail -3 /tmp/g56-selfcheck.log
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -q 'PASS=14 FAIL=0' /tmp/g56-selfcheck.log || fail "G5 selfcheck PASS/FAIL line"

echo "== G6 disclosure: e18 HEAD prove wave-geom (width MAY change; identity gated in G3)"
W=/tmp/g56-e18; mkdir -p "$W"
printf '%s' 9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4 > "$W/seed.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/seed.hex').read()))"
CARGO_TARGET_DIR="$ROOT/target" "$ROOT/target/release/magnetar-preprocess" --program guests/scale/bin/fibonacci-scale.e18.elf --vk "$W/vk.bin" >/dev/null 2>&1 || fail "G6 preprocess"
CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_TIMING=1 MAGNETAR_RSS=1 python3 "$ROOT/scripts/peak_rss.py" \
  "$ROOT/target/release/magnetar-prove" --program guests/scale/bin/fibonacci-scale.e18.elf \
  --input "$W/seed.bin" --cycles 262144 --proof "$W/proof.bin" --public "$W/public.json" 2>&1 \
  | grep -aE 'wave-geom|enc:stream|PEAK_RSS_BYTES|WALL_MS|^EXIT' | tail -8
CARGO_TARGET_DIR="$ROOT/target" "$ROOT/target/release/magnetar-verify" --vk "$W/vk.bin" \
  --cycles 262144 --proof "$W/proof.bin" --public "$W/public.json" >/dev/null 2>&1 || fail "G6 verify"

echo "diet16v2-g56: G5+G6 GREEN"
exit 0
