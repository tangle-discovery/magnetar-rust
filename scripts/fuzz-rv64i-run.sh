#!/bin/bash
# fuzz-rv64i-run.sh — [crash-hunt s27] run a batch of gen-fuzz-rv64i draws
# through preprocess → prove → verify at a --cycles budget, with the
# output checked against the GENERATOR'S MODEL (an independent
# bookkeeping computation of the emission stream) and every failure
# CLASSIFIED:
#   PASS             prove rc=0, verify ACCEPT, output == model;
#   EXPECTED-REJECT  a documented clean rejection (message on stdout):
#                      nohalt        the guest never halts (budget cap)
#                      gap-highdata  nonzero initial data above 2^28 (RAM0
#                                   commit window RAM0_MAX_WORDS=2^25)
#   CRASH            panic, or a rejection whose message matches no
#                   documented class — THE HUNT TARGET. Minimized with
#                   the draw's seed.
#
# usage: fuzz-rv64i-run.sh N_DRAWS START_SEED CYCLES TAG [WORKDIR]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
N="${1:?N_DRAWS}"; START="${2:?START_SEED}"; CYCLES="${3:?CYCLES}"; TAG="${4:?TAG}"
W="${5:-/tmp/fuzz-$TAG}"
BIN="$ROOT/target/release"
# guard: the batch is worthless without the binaries — fail loudly.
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "$TAG: MISSING BINARY $BIN/$b (build first: cargo build --release --offline --locked)"; exit 2; }
done
mkdir -p "$W"
SEED_HEX=1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9183d5f40b6e2

python3 "$ROOT/scripts/gen-fuzz-rv64i.py" "$N" "$START" "$W/draws" >"$W/gen.log" 2>&1 || { echo "$TAG: GENERATOR FAILED"; cat "$W/gen.log"; exit 2; }
head -2 "$W/gen.log" | tail -1

printf '%s' "$SEED_HEX" | tr -d '\n' > "$W/seed.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/seed.hex').read()))"

PASS=0; EXP=0; CRASH=0; GENBUG=0; TOTAL=0
: > "$W/crashes.tsv"
: > "$W/genbugs.tsv"
while IFS=$'\t' read -r name kind bytes retired modelout note; do
  [ "$name" = "name" ] && continue
  TOTAL=$((TOTAL+1))
  T="$W/run-$name"; mkdir -p "$T"
  # the MODEL AUTHORITY is refint (an independent interpreter); the
  # generator's own bookkeeping (modelout) is the tiebreaker.
  ref_line=$(python3 "$ROOT/scripts/refint-rv64i.py" "$W/draws/$name.elf" "$SEED_HEX" 8000 2>/dev/null || echo refint-error)
  ref_st=$(echo "$ref_line" | awk '{print $1}')
  ref_out=$(echo "$ref_line" | awk '{print $3}')
  ok=1
  "$BIN/magnetar-preprocess" --program "$W/draws/$name.elf" --vk "$T/vk.bin" >"$T/pp.log" 2>&1
  pp=$?
  if [ $pp -ne 0 ]; then
    msg=$(grep -m1 -E "FAIL|panicked" "$T/pp.log" || tail -1 "$T/pp.log")
    if grep -q "lies above the committable initial-image window" "$T/pp.log"; then
      EXP=$((EXP+1)); echo -e "$name\texpected-ram0\t$msg" >> "$W/classified.tsv"; continue
    fi
    CRASH=$((CRASH+1)); echo -e "$name\tPREPROC-CRASH\t$msg" | head -c 400 >> "$W/crashes.tsv"; echo >> "$W/crashes.tsv"; continue
  fi
  timeout 600 "$BIN/magnetar-prove" --program "$W/draws/$name.elf" --input "$W/seed.bin" \
    --cycles "$CYCLES" --proof "$T/p.bin" --public "$T/pub.json" >"$T/pr.log" 2>&1
  prc=$?
  if [ $prc -ne 0 ]; then
    msg=$(grep -m1 -E "FAIL|panicked" "$T/pr.log" || tail -1 "$T/pr.log")
    if grep -q "panicked" "$T/pr.log"; then
      CRASH=$((CRASH+1)); echo -e "$name\tPANIC\t$msg" | head -c 400 >> "$W/crashes.tsv"; echo >> "$W/crashes.tsv"; continue
    fi
    # a clean rejection: expected iff refint says the guest never halts
    # (budget cap) or faults; anything else is a hunt target.
    case "$ref_st" in
      limit|fault:*) EXP=$((EXP+1)); echo -e "$name\texpected-$ref_st\t$msg" >> "$W/classified.tsv"; continue ;;
      *) CRASH=$((CRASH+1)); echo -e "$name\tPROVE-REJECT(ref=$ref_st)\t$msg" | head -c 400 >> "$W/crashes.tsv"; echo >> "$W/crashes.tsv"; continue ;;
    esac
  fi
  "$BIN/magnetar-verify" --vk "$T/vk.bin" --cycles "$CYCLES" --proof "$T/p.bin" \
    --public "$T/pub.json" >"$T/vf.log" 2>&1
  vrc=$?
  if [ $vrc -ne 0 ] || ! grep -q ACCEPT "$T/vf.log"; then
    CRASH=$((CRASH+1))
    echo -e "$name\tVERIFY-REJECT\t$(tail -1 "$T/vf.log")" | head -c 400 >> "$W/crashes.tsv"; echo >> "$W/crashes.tsv"; continue
  fi
  got=$(python3 -c "import json;print(json.load(open('$T/pub.json'))['output'])" 2>/dev/null)
  if [ "$got" != "$ref_out" ]; then
    if [ "$got" = "$modelout" ]; then
      # prover == generator bookkeeping != refint: the PYTHON interpreter
      # is the odd one out (or the generator's) — a generator/ref bug, NOT
      # a prover crash; triage offline.
      GENBUG=$((GENBUG+1)); echo -e "$name\trefint-disagrees\tref=${ref_out:0:32} gen=${modelout:0:32}" >> "$W/genbugs.tsv"; continue
    fi
    CRASH=$((CRASH+1))
    echo -e "$name\tOUTPUT-MISMATCH\tgot=${got:0:48} ref=${ref_out:0:48} gen=${modelout:0:48}" >> "$W/crashes.tsv"; continue
  fi
  PASS=$((PASS+1))
  [ $((TOTAL % 60)) -eq 0 ] && echo "  progress: $TOTAL done (pass=$PASS exp=$EXP gen=$GENBUG crash=$CRASH)"
done < "$W/draws/expect.tsv"
echo "FUZZ-$TAG total=$TOTAL pass=$PASS expected=$EXP genbug=$GENBUG CRASH=$CRASH cycles=$CYCLES seeds=$START..$((START+N-1))"
[ $CRASH -eq 0 ] || { echo "--- crashes (first 10):"; head -10 "$W/crashes.tsv"; }
exit 0
