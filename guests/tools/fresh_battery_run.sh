#!/usr/bin/env bash
# fresh_battery_run.sh — the FRESH-ELF regression runner: for every battery
# ELF (guests/fresh/*), run the full pipeline the way the check does:
#   preprocess -> prove --cycles 4096 -> verify (jailed too) -> output hex
#   == independent model; and, when the guest's natural T = next_pow2(retired)
#   exceeds 4096, prove+verify at that T as well.
# usage: fresh_battery_run.sh [outdir] [name ...]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
PRE="$BIN/magnetar-preprocess"; PROVE="$BIN/magnetar-prove"; VERIFY="$BIN/magnetar-verify"
RVRUN="$BIN/rvrun"
FRESH="$ROOT/guests/fresh"
OUT="${1:-/tmp/magnetar-fresh-run}"; shift || true
NAMES=("$@")
[ ${#NAMES[@]} -eq 0 ] && NAMES=($(cd "$FRESH" && ls *.elf | sed 's/\.elf$//'))
mkdir -p "$OUT"
rm -f "$OUT"/fails.txt

SEED=1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2

next_pow2() { python3 -c "import sys; n=int(sys.argv[1]); print(1 << (n-1).bit_length())" "$1"; }

printf "%-24s %8s %8s %9s %9s %9s %9s %8s %s\n" guest a_rom retired T pp_s prove_s verify_s jail model
FAIL=0
for name in "${NAMES[@]}"; do
  elf="$FRESH/$name.elf"
  [ -f "$elf" ] || { echo "MISSING $elf"; echo "$name MISSING" >> "$OUT/fails.txt"; FAIL=1; continue; }
  w="$OUT/$name"; mkdir -p "$w"
  python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex('$SEED'))" > "$w/seed.bin"
  line="$(printf "%-24s" "$name")"
  # model + retired from the independent sources
  if [[ "$name" == fresh-rc-* ]]; then
    model_hex="$(python3 guests/tools/fresh_models.py expect "$name" "$SEED")"
    retired="$("$RVRUN" "$elf" "$SEED" 2>&1 >/dev/null | sed 's/cycles: //')"
  else
    exp="$(python3 guests/tools/fresh_battery.py expect "$elf" "$SEED")"
    model_hex="$(cut -d' ' -f1 <<<"$exp")"
    retired="$(cut -d' ' -f2 <<<"$exp")"
  fi
  a_rom="$("$BIN/romreport" "$elf" 2>/dev/null | sed 's/.*a_rom=\([0-9]*\).*/\1/')"
  natural_t="$(next_pow2 "$retired")"
  t_flag=4096
  [ "$natural_t" -gt 4096 ] && t_flag="$natural_t"

  t0=$(date +%s.%N)
  "$PRE" --program "$elf" --vk "$w/vk.bin" >/dev/null 2>"$w/pre.err" || { echo "$name PREPROCESS FAIL"; cat "$w/pre.err"; echo "$name PREPROCESS" >> "$OUT/fails.txt"; FAIL=1; continue; }
  t1=$(date +%s.%N)
  "$PROVE" --program "$elf" --input "$w/seed.bin" --cycles 4096 --proof "$w/proof.bin" --public "$w/public.json" >/dev/null 2>"$w/prove.err" || { echo "$name PROVE FAIL"; cat "$w/prove.err"; echo "$name PROVE" >> "$OUT/fails.txt"; FAIL=1; continue; }
  t2=$(date +%s.%N)
  "$VERIFY" --vk "$w/vk.bin" --cycles 4096 --proof "$w/proof.bin" --public "$w/public.json" >/dev/null 2>"$w/verify.err" || { echo "$name VERIFY FAIL"; cat "$w/verify.err"; echo "$name VERIFY" >> "$OUT/fails.txt"; FAIL=1; }
  t3=$(date +%s.%N)
  jail="$w/jail"; rm -rf "$jail"; mkdir -p "$jail"
  cp "$w/vk.bin" "$w/proof.bin" "$w/public.json" "$jail/"
  ( cd "$jail" && "$VERIFY" --vk vk.bin --cycles 4096 --proof proof.bin --public public.json ) >/dev/null 2>&1 || { echo "$name JAIL VERIFY FAIL"; echo "$name JAIL" >> "$OUT/fails.txt"; FAIL=1; }
  jail=ok
  [ -f "$OUT/fails.txt" ] && grep -q "^$name JAIL" "$OUT/fails.txt" && jail=FAIL
  t4=$(date +%s.%N)

  # output vs independent model
  got_hex="$(python3 -c "import json; print(json.load(open('$w/public.json'))['output'])")"
  if [[ "$got_hex" != "$model_hex" ]]; then
    echo "$name OUTPUT != MODEL"; echo "$name MODEL" >> "$OUT/fails.txt"; FAIL=1
  fi
  model=ok
  [ -f "$OUT/fails.txt" ] && grep -q "^$name MODEL" "$OUT/fails.txt" && model=FAIL

  # natural-T prove when bigger than the 4096 floor
  if [ "$natural_t" -gt 4096 ]; then
    "$PROVE" --program "$elf" --input "$w/seed.bin" --cycles "$natural_t" --proof "$w/proof-n.bin" --public "$w/public-n.json" >/dev/null 2>"$w/prove-n.err" \
      && "$VERIFY" --vk "$w/vk.bin" --cycles "$natural_t" --proof "$w/proof-n.bin" --public "$w/public-n.json" >/dev/null 2>&1 \
      || { echo "$name NATURAL-T FAIL"; echo "$name NATURAL" >> "$OUT/fails.txt"; FAIL=1; }
  fi

  pp=$(python3 -c "print(f'{$t1-$t0:.1f}')"); pv=$(python3 -c "print(f'{$t2-$t1:.1f}')")
  vf=$(python3 -c "print(f'{$t3-$t2:.1f}')"); jv=$(python3 -c "print(f'{$t4-$t3:.1f}')")
  printf "%-24s %8s %8s %9s %9s %9s %9s %8s %s\n" "$name" "$a_rom" "$retired" "$t_flag" "$pp" "$pv" "$vf" "$jail" "$model"
done
echo "----------------------------------------"
if [ "$FAIL" != 0 ]; then
  echo "FRESH BATTERY: FAILURES:"; cat "$OUT/fails.txt"
  exit 1
fi
echo "FRESH BATTERY: ALL GREEN"
