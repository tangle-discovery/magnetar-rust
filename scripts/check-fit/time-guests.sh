#!/usr/bin/env bash
# check-fit timing harness: per-guest preprocess / prove@N / verify / jailed-verify
# with sizes and wall-clock seconds. Sequential — mirrors the check's own ordering.
# usage: time-guests.sh <repo> <cycles> <outdir> [guest...]
set -u
W="$1"; CYC="$2"; OUT="$3"; shift 3
BINDIR="${CARGO_TARGET_DIR:-$W/target}/release"
PRE="$BINDIR/magnetar-preprocess"; PROVE="$BINDIR/magnetar-prove"; VERIFY="$BINDIR/magnetar-verify"
GUESTS="${@:-}"
[ -z "$GUESTS" ] && GUESTS=$(python3 -c "import json;print(' '.join(json.load(open('$W/magnetar.json'))['guests'].keys()))")
mkdir -p "$OUT"
ts() { date +%s.%N; }
el() { python3 -c "print(f'{$2-$1:.2f}')"; }
printf "%-24s %10s %10s %10s %10s %9s %9s\n" guest prepro_s prove_s verify_s jailver_s proof_B vk_B > "$OUT/table.txt"
TOT_PRE=0; TOT_PROVE=0; TOT_VER=0
for g in $GUESTS; do
  elf="$W/guests/$g.elf"
  head -c 32 /dev/urandom > "$OUT/seed-$g.bin"
  t0=$(ts)
  $PRE --program "$elf" --vk "$OUT/vk-$g.bin" >/dev/null 2>"$OUT/pre-$g.err" || { echo "$g PREPROCESS FAIL" >> "$OUT/fails.txt"; cat "$OUT/pre-$g.err"; continue; }
  t1=$(ts)
  $PROVE --program "$elf" --input "$OUT/seed-$g.bin" --cycles "$CYC" --proof "$OUT/p-$g.bin" --public "$OUT/pub-$g.json" >/dev/null 2>"$OUT/prove-$g.err" || { echo "$g PROVE FAIL" >> "$OUT/fails.txt"; cat "$OUT/prove-$g.err"; continue; }
  t2=$(ts)
  $VERIFY --vk "$OUT/vk-$g.bin" --cycles "$CYC" --proof "$OUT/p-$g.bin" --public "$OUT/pub-$g.json" >/dev/null 2>&1 || echo "$g VERIFY FAIL (unjailed)" >> "$OUT/fails.txt"
  t3=$(ts)
  jail="$OUT/jail-$g"; rm -rf "$jail"; mkdir -p "$jail"
  cp "$OUT/vk-$g.bin" "$OUT/p-$g.bin" "$OUT/pub-$g.json" "$jail/"
  ( cd "$jail" && $VERIFY --vk "vk-$g.bin" --cycles "$CYC" --proof "p-$g.bin" --public "pub-$g.json" ) >/dev/null 2>&1 || echo "$g JAIL VERIFY FAIL" >> "$OUT/fails.txt"
  t4=$(ts)
  pb=$(stat -c%s "$OUT/p-$g.bin"); vb=$(stat -c%s "$OUT/vk-$g.bin")
  pre=$(el "$t0" "$t1"); pv=$(el "$t1" "$t2"); vf=$(el "$t2" "$t3"); jv=$(el "$t3" "$t4")
  printf "%-24s %10s %10s %10s %10s %9s %9s\n" "$g" "$pre" "$pv" "$vf" "$jv" "$pb" "$vb" >> "$OUT/table.txt"
  TOT_PRE=$(python3 -c "print(f'{$TOT_PRE+$pre:.2f}')"); TOT_PROVE=$(python3 -c "print(f'{$TOT_PROVE+$pv:.2f}')"); TOT_VER=$(python3 -c "print(f'{$TOT_VER+$vf:.2f}')")
done
printf "%-24s %10s %10s %10s\n" TOTAL "$TOT_PRE" "$TOT_PROVE" "$TOT_VER" >> "$OUT/table.txt"
cat "$OUT/table.txt"
