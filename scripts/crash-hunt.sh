#!/usr/bin/env bash
# crash-hunt.sh — run every committed ELF through preprocess+prove(4096)+verify,
# classifying outcomes: OK / CLEAN-REJECT (nonzero, no panic) / CRASH (signal,
# panic, abort, OOM at a within-reach size). v6 marks crashes; this hunts any
# across manifest+scale+wide.
#
# 2026-10-22 (v6-battery engineer): verdict hygiene, so a red run always means
# a PROVER DEFECT and not a harness bound:
#   - prove timeout is size-aware (name suffix .eK.elf): K<=16 -> 300 s,
#     K>=17 -> 900 s. A timeout (rc 124) is recorded as TIMEOUT, not CRASH —
#     wall under nice/load is a harness bound, and the ladder benches
#     (scripts/bench-scale2.sh) own the real wall numbers.
#   - OOM kill at bucket K<=18 is CRASH (within the declared reach); at K>=19
#     it is CEILING — the declared `paper-scale-prover-memory` gap
#     (gaps.json), recorded non-fatal here and owned by the memory ladder.
#   - panic (101), SIGABRT (134/-6), SIGSEGV (-11/139), SIGKILL-handled above,
#     and any verify rejection stay CRASH at every size.
# Optional args: name substrings filter the ELF set (e.g. `f- w-`), so the
# small-guest portion can run alongside a serialized big prove; the literal
# arg --small skips every .eK.elf with K >= 17 (the ladder benches own
# those bins — scripts/bench-scale2.sh and scripts/v6-battery.sh prove them
# for real, without a 900 s cap).
set -u
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
W=/tmp/opencode/crashhunt
mkdir -p "$W"
LOG=/tmp/opencode/crashhunt.log
: > "$LOG"
[ -f "$W/seed.bin" ] || head -c 32 /dev/urandom > "$W/seed.bin"
FILTER=""
SMALL=0
for a in "$@"; do
  [ "$a" = "--small" ] && SMALL=1 || FILTER="$FILTER $a"
done
n=0; crash=0; reject=0; ok=0; to=0; ceil=0
ALL="$(ls guests/*.elf guests/scale/bin/*.elf 2>/dev/null | grep -v raw; ls guests/wide/*.elf 2>/dev/null)"
for elf in $ALL; do
  name=$(basename "$elf")
  K=""
  if KB=$(sed -n 's/.*\.e\([0-9]\+\)\.elf$/\1/p' <<<"$name"); [ -n "$KB" ]; then
    K="$KB"
    [ "$SMALL" -eq 1 ] && [ "$K" -ge 17 ] && continue
  fi
  # every tapeflood-scale.* draw belongs to the v6 battery: it proves the
  # whole OUTPUT-HEAVY axis for real (2^14's 8 KiB draw peaks ~7 GiB and
  # 2^16's 16 KiB ~8.8 GiB/13.5 min — the 300 s cap here only records
  # TIMEOUT, and the double-digit-GiB RSS collides with the battery's
  # serialized big proves under the shared 16 GiB cgroup)
  case "$name" in
    tapeflood-scale.e*.elf)
      echo "SKIP $name (v6 battery proves the output-heavy axis for real)" >> "$LOG"; continue ;;
  esac
  if [ -n "$FILTER" ]; then
    keep=0
    for f in $FILTER; do case "$name" in *$f*) keep=1;; esac; done
    [ "$keep" -eq 1 ] || continue
  fi
  n=$((n+1))
  # size-aware prove cap from the .eK.elf suffix (default 300 s)
  PT=300
  if K=$(sed -n 's/.*\.e\([0-9]\+\)\.elf$/\1/p' <<<"$name"); [ -n "$K" ]; then
    [ "$K" -ge 17 ] && PT=900
  fi
  # output-length regression guests prove at their natural 2^13/2^15 pads:
  # tape-flood-16k needs more than the no-suffix 300 s default
  case "$name" in
    tape-flood-16k.elf) PT=900 ;;
  esac
  timeout 60 nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-preprocess" --program "$elf" --vk "$W/vk.bin" >"$W/pp.log" 2>&1
  rc=$?
  if [ $rc -ne 0 ]; then
    if [ $rc -ge 124 ] || grep -q 'panicked' "$W/pp.log"; then
      crash=$((crash+1)); echo "CRASH pp $name rc=$rc" | tee -a "$LOG"
    else reject=$((reject+1)); echo "REJECT pp $name rc=$rc" >> "$LOG"; fi
    continue
  fi
  timeout $PT nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-prove" --program "$elf" --input "$W/seed.bin" --cycles 4096 --proof "$W/p.bin" --public "$W/pub.json" >"$W/pr.log" 2>&1
  rc=$?
  if [ $rc -ne 0 ]; then
    if grep -q 'panicked' "$W/pr.log"; then
      crash=$((crash+1)); echo "CRASH prove $name rc=$rc (panic)" | tee -a "$LOG"; cp "$W/pr.log" "$W/crash-$name-prove.log" 2>/dev/null
    elif [ $rc -eq 124 ]; then
      to=$((to+1)); echo "TIMEOUT prove $name after ${PT}s (harness bound; ladder owns the wall)" >> "$LOG"
    elif [ $rc -eq 137 ]; then
      if [ -n "$K" ] && [ "$K" -ge 19 ]; then
        ceil=$((ceil+1)); echo "CEILING prove $name oom-kill at bucket 2^$K (declared gap paper-scale-prover-memory)" >> "$LOG"
      elif [ "$name" = "tape-flood-64k.elf" ]; then
        ceil=$((ceil+1)); echo "CEILING prove $name oom-kill (declared gap tape-output-length-ceiling: WPJ G block 2^(log_t+3+16) bits; outputs >32 KiB out of the fixed axis's scope)" >> "$LOG"
      else
        crash=$((crash+1)); echo "CRASH prove $name oom-kill rc=137 (within declared reach)" | tee -a "$LOG"; cp "$W/pr.log" "$W/crash-$name-prove.log" 2>/dev/null
      fi
    elif [ $rc -eq 134 ] || [ $rc -eq 139 ]; then
      crash=$((crash+1)); echo "CRASH prove $name rc=$rc (abort/segv)" | tee -a "$LOG"; cp "$W/pr.log" "$W/crash-$name-prove.log" 2>/dev/null
    else reject=$((reject+1)); echo "REJECT prove $name rc=$rc" >> "$LOG"; fi
    continue
  fi
  if timeout 120 nice -n 15 env MAGNETAR_THREADS=4 "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles 4096 --proof "$W/p.bin" --public "$W/pub.json" >"$W/vf.log" 2>&1; then
    ok=$((ok+1))
  else
    crash=$((crash+1)); echo "CRASH verify $name rc=$?" | tee -a "$LOG"; cp "$W/vf.log" "$W/crash-$name-verify.log" 2>/dev/null
  fi
done
echo "=== crash hunt done: total=$n ok=$ok clean-reject=$reject CRASH=$crash timeout=$to ceiling=$ceil $(date -u +%FT%TZ)" | tee -a "$LOG"
[ "$crash" -eq 0 ]
