#!/usr/bin/env bash
# tfmax_run.sh — prove the python-generated output-heavy MAX-draw guests
# (tfmax-e14/15/16: 10,800 / 21,600 / 43,200 B outputs — the per-class
# near-max draws the v6 mirror never ran), one prove at a time, with the
# v6 RAM discipline (wait while any >2 GiB magnetar-prove runs).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
CORPUS="$ROOT/benches/verdict-hunt/corpus"
W=/tmp/opencode/verdict-hunt-tfmax
mkdir -p "$W"

wait_quiet() {
  local i p rss busy
  for i in $(seq 1 60); do
    busy=0
    for p in /proc/[0-9]*/cmdline; do
      case "$(tr '\0' ' ' < "$p" 2>/dev/null)" in
        *magnetar-prove*)
          rss=$(awk '/VmRSS/{print $2}' "${p/cmdline/status}" 2>/dev/null)
          [ -n "$rss" ] && [ "$rss" -gt 2097152 ] && busy=1
          ;;
      esac
    done
    [ "$busy" -eq 0 ] && return 0
    sleep 15
  done
  echo "wait_quiet: 15 min bound hit; proceeding" >&2
}

echo "name,K,cycles,retired_model,out_bytes,prove_wall_s,prove_rss_MiB,proof_bytes,verify_ms,outcome,out_match"

while IFS=$'\t' read -r name K words iters retired inb outb elfb modelout; do
  [ "$name" = "name" ] && continue
  elf="$CORPUS/$name.elf"
  cyc=$((1 << K))
  env MAGNETAR_THREADS=4 "$BIN/magnetar-preprocess" --program "$elf" --vk "$W/vk.bin" >/dev/null 2>&1 \
    || { echo "$name,$K,$cyc,$retired,$outb,0,0,0,0,PREPROCESS-FAIL,-"; continue; }
  wait_quiet
  rm -f "$W/p.bin"
  timeout 1800 python3 scripts/peak_rss.py env MAGNETAR_THREADS=4 \
    "$BIN/magnetar-prove" --program "$elf" --input "$W/seed.bin" --cycles "$cyc" \
    --proof "$W/p.bin" --public "$W/pub.json" >"$W/rss.txt" 2>"$W/pr.log"
  rc=$?
  read -r wall rss prc < <(awk '/^WALL_MS/{w=$2}/^PEAK_RSS_BYTES/{r=$2}/^EXIT/{e=$2}END{printf "%.1f %.1f %d", w/1000, r/1048576, e}' "$W/rss.txt")
  [ -n "${prc:-}" ] || { wall=0; rss=0; prc=$rc; }
  PB=$(stat -c%s "$W/p.bin" 2>/dev/null || echo 0)
  vms=0; OUT="PROVE-EXIT-$prc"; om="-"
  if grep -q panicked "$W/pr.log" 2>/dev/null; then OUT=PANIC; fi
  if [ "$prc" = 0 ]; then
    OUT=OK
    t0=$(date +%s.%N)
    if timeout 600 "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles "$cyc" \
        --proof "$W/p.bin" --public "$W/pub.json" >"$W/vf.log" 2>&1; then
      vms=$(python3 -c "import time;print(int((time.time()-$t0)*1000))")
    else
      OUT="VERIFY-FAIL-$?"; vms=$(python3 -c "import time;print(int((time.time()-$t0)*1000))")
    fi
    got=$(python3 -c "import json;print(json.load(open('$W/pub.json'))['output'])" 2>/dev/null)
    [ "$got" = "$modelout" ] && om=YES || om=NO
  fi
  echo "$name,$K,$cyc,$retired,$outb,$wall,$rss,$PB,$vms,$OUT,$om"
done < "$CORPUS/tfmax-expect.tsv"
echo "=== tfmax run done $(date -u +%FT%TZ)"
