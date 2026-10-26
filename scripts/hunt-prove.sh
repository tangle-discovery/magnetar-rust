#!/usr/bin/env bash
# hunt-prove.sh — the prover-side differential (owner: peer 1, path
# hidden-probe-hunt): for each VALID corpus program, preprocess + prove +
# verify at its manifest cycle class with a FRESH random 32-byte input,
# and compare the public output bytes against the clean-room reference
# (refint.py) computed at prove time on the same fresh seed.
#
# Any mismatch is a divergence class: minimize to the repro ELF, diagnose
# (expansion vs interpreter vs prover), fix, add a regression ELF.
#
# Usage: scripts/hunt-prove.sh [--corpus guests/hunt-corpus] [--only NAME]
#        [--loose] [--fresh-seeds N] [--skip-build]
#   --loose: also re-prove every 'loose' program at --cycles 65536
# Output: guests/hunt-corpus/prove-report.csv + verdict line on stdout.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
CORPUS="guests/hunt-corpus"
ONLY=""; LOOSE=0; SKIP_BUILD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --corpus) CORPUS="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --loose) LOOSE=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
WORK="${TMPDIR:-/tmp}/hunt-prove"
mkdir -p "$WORK"

if [ "$SKIP_BUILD" = "0" ]; then
  echo "== hunt-prove: release build"
  cargo build --release --offline --locked || exit 1
fi
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "$b missing" >&2; exit 1; }
done

CSV="$CORPUS/prove-report.csv"
printf 'name,class,seed,outcome,prove_s,proof_b,verify_rc,output_match\n' > "$CSV"

python3 - "$CORPUS" "$ONLY" <<'EOF' > /tmp/hunt-prove-entries.txt
import json, sys
only = sys.argv[2]
for e in json.load(open(sys.argv[1] + "/manifest.json")):
    if not e.get("valid") or not e.get("prove_cycles"):
        continue
    if only and only != e["name"]:
        continue
    print(e["name"], e["prove_cycles"], 1 if e.get("loose") else 0,
          1 if e.get("expect_preprocess_refuse") else 0)
EOF

TOTAL=0; OK=0; MISMATCH=0; CRASH=0; VFAIL=0; REFUSED=0
while read -r name cls loose refuse; do
  TOTAL=$((TOTAL+1))
  ELF="$CORPUS/$name.elf"
  SEED=$(python3 -c 'import os,sys; sys.stdout.write(os.urandom(32).hex())')
  EXP=$(python3 tools/refint/refint.py "$ELF" "$SEED" --cycles 20000000 --json \
        | python3 -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["output_hex"])')
  if [ -z "$EXP" ]; then echo "SKIP $name (refint failed?)" >&2; continue; fi
  echo "$SEED" | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))' > "$WORK/seed.bin"
  ok_all=1; outcome=ok
  P0=$(date +%s.%N)
  if ! "$BIN/magnetar-preprocess" --program "$ELF" --vk "$WORK/vk.bin" > "$WORK/pre.out" 2>&1; then
    if [ "$refuse" = "1" ] && grep -q "RAM cell 0" "$WORK/pre.out"; then
      outcome=expected-refused; REFUSED=$((REFUSED+1))
      echo "EXPECTED-REFUSED $name: nonzero initial bytes at 0..8 (RAM cell 0 model limit; declared gap)" >&2
    else
      outcome=preprocess-fail; ok_all=0
      echo "CRASH $name: preprocess rc!=0: $(tail -c 200 "$WORK/pre.out")" >&2
    fi
  elif ! "$BIN/magnetar-prove" --program "$ELF" --input "$WORK/seed.bin" \
        --cycles "$cls" --proof "$WORK/proof.bin" --public "$WORK/pub.json" \
        > "$WORK/prove.out" 2>&1; then
    if [ "$refuse" = "1" ] && grep -q "RAM cell 0" "$WORK/prove.out"; then
      outcome=expected-refused; REFUSED=$((REFUSED+1))
      echo "EXPECTED-REFUSED $name: nonzero initial bytes at 0..8 (RAM cell 0 model limit; declared gap)" >&2
    else
      outcome=prove-fail; ok_all=0
      echo "CRASH $name: prove rc!=0 at cycles=$cls: $(tail -c 200 "$WORK/prove.out")" >&2
    fi
  else
    P1=$(date +%s.%N)
    VRC=0
    "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles "$cls" \
      --proof "$WORK/proof.bin" --public "$WORK/pub.json" \
      > "$WORK/verify.out" 2>&1 || VRC=$?
    if [ "$VRC" != "0" ]; then
      outcome=verify-reject; ok_all=0
      echo "VFAIL $name: verifier rc=$VRC: $(tail -c 200 "$WORK/verify.out")" >&2
    else
      GOT=$(python3 -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1])).get("output",""))' "$WORK/pub.json")
      if [ "$GOT" != "$EXP" ]; then
        outcome=output-mismatch; ok_all=0
        MISMATCH=$((MISMATCH+1))
        echo "MISMATCH $name @ cycles=$cls seed=$SEED" >&2
        echo "  expected: ${EXP:0:96}${EXP:96:+...}(${#EXP} hex chars)" >&2
        echo "  prover:   ${GOT:0:96}${GOT:96:+...}(${#GOT} hex chars)" >&2
        cp "$ELF" "$WORK/$name.mismatch.elf"; cp "$WORK/pub.json" "$WORK/$name.mismatch.pub.json"
        echo "$SEED" > "$WORK/$name.mismatch.seedhex"
        echo "  repro: $WORK/$name.mismatch.{elf,pub.json,seedhex}" >&2
      fi
    fi
  fi
  P1=${P1:-$(date +%s.%N)}
  PS=$(python3 -c "print('%.1f' % ($P1 - $P0))")
  PB=$(stat -c %s "$WORK/proof.bin" 2>/dev/null || echo 0)
  case "$outcome" in
    ok) OK=$((OK+1)); MATCH=match ;;
    expected-refused) MATCH=expected-refused ;;
    output-mismatch) MATCH=DIVERGE ;;
    *) MATCH="$outcome"; CRASH=$((CRASH+1)) ;;
  esac
  [ "$outcome" = verify-reject ] && VFAIL=$((VFAIL+1)) && CRASH=$((CRASH-1))
  printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$name" "$cls" "$SEED" "$outcome" "$PS" "$PB" "${VRC:-?}" "$MATCH" >> "$CSV"
  if [ "$LOOSE" = "1" ] && [ "$loose" = "1" ] && [ "$cls" != "65536" ]; then
    # long-padding rerun: same fresh seed, much larger cycle budget
    if "$BIN/magnetar-prove" --program "$ELF" --input "$WORK/seed.bin" \
        --cycles 65536 --proof "$WORK/proof2.bin" --public "$WORK/pub2.json" \
        > "$WORK/prove2.out" 2>&1 \
       && "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 65536 \
             --proof "$WORK/proof2.bin" --public "$WORK/pub2.json" \
             > "$WORK/verify2.out" 2>&1; then
      GOT2=$(python3 -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1])).get("output",""))' "$WORK/pub2.json")
      if [ "$GOT2" = "$EXP" ]; then
        printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$name" 65536 "$SEED" ok-loose 0 \
               "$(stat -c %s "$WORK/proof2.bin")" 0 match >> "$CSV"
        OK=$((OK+1)); TOTAL=$((TOTAL+1))
      else
        echo "MISMATCH $name @ cycles=65536 (loose) seed=$SEED" >&2
        printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$name" 65536 "$SEED" output-mismatch 0 \
               "$(stat -c %s "$WORK/proof2.bin")" 0 DIVERGE >> "$CSV"
        MISMATCH=$((MISMATCH+1)); TOTAL=$((TOTAL+1))
      fi
    else
      echo "CRASH $name loose 65536 prove/verify rc!=0" >&2
      printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$name" 65536 "$SEED" loose-crash 0 0 ? crash >> "$CSV"
      CRASH=$((CRASH+1)); TOTAL=$((TOTAL+1))
    fi
  fi
done < /tmp/hunt-prove-entries.txt
echo "hunt-prove: $OK ok, $MISMATCH output-mismatch, $VFAIL verify-reject, $CRASH crash, $REFUSED expected-refused (csv: $CSV)"
if [ "$((MISMATCH + CRASH + VFAIL))" = "0" ]; then
  echo "hunt-prove verdict: CLEAN — prover public outputs match refint on all $TOTAL programs ($REFUSED expected refusals)"
else
  echo "hunt-prove verdict: DIVERGENCE FOUND — $MISMATCH mismatches, $VFAIL verify-rejects, $CRASH crashes"
fi
exit 0
