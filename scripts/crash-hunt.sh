#!/usr/bin/env bash
# crash-hunt.sh — run every committed ELF through preprocess+prove(4096)+verify,
# classifying outcomes: OK / CLEAN-REJECT (nonzero, no panic) / CRASH (signal,
# panic, timeout). v6 marks crashes in the score; this hunts for any.
set -u
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
W=/tmp/opencode/crashhunt
mkdir -p "$W"
LOG=/tmp/opencode/crashhunt.log
: > "$LOG"
n=0; crash=0; reject=0; ok=0
for elf in $(ls guests/*.elf guests/scale/bin/*.elf 2>/dev/null | grep -v raw; ls guests/wide/*.elf 2>/dev/null); do
  n=$((n+1))
  name=$(basename "$elf")
  if ! timeout 60 nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-preprocess" --program "$elf" --vk "$W/vk.bin" >"$W/pp.log" 2>&1; then
    rc=$?
    if [ $rc -ge 124 ] || grep -q 'panicked' "$W/pp.log"; then
      crash=$((crash+1)); echo "CRASH pp $name rc=$rc" | tee -a "$LOG"
    else reject=$((reject+1)); echo "REJECT pp $name rc=$rc" >> "$LOG"; fi
    continue
  fi
  if ! timeout 300 nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-prove" --program "$elf" --input "$W/seed.bin" --cycles 4096 --proof "$W/p.bin" --public "$W/pub.json" >"$W/pr.log" 2>&1; then
    rc=$?
    if [ $rc -ge 124 ] || [ $rc -eq 137 ] || grep -q 'panicked' "$W/pr.log"; then
      crash=$((crash+1)); echo "CRASH prove $name rc=$rc" | tee -a "$LOG"; cp "$W/pr.log" "$W/crash-$name-prove.log" 2>/dev/null
    else reject=$((reject+1)); echo "REJECT prove $name rc=$rc" >> "$LOG"; fi
    continue
  fi
  if timeout 120 nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles 4096 --proof "$W/p.bin" --public "$W/pub.json" >"$W/vf.log" 2>&1; then
    ok=$((ok+1))
  else
    crash=$((crash+1)); echo "CRASH verify $name rc=$?" | tee -a "$LOG"; cp "$W/vf.log" "$W/crash-$name-verify.log" 2>/dev/null
  fi
done
echo "=== crash hunt done: total=$n ok=$ok clean-reject=$reject CRASH=$crash $(date -u +%FT%TZ)" | tee -a "$LOG"
[ "$crash" -eq 0 ]
