#!/usr/bin/env bash
# hunt-crosscheck.sh — refint (clean-room python reference) vs rvrun (repo
# interpreter) over the hidden-probe-hunt corpus (owner: peer 1, path
# hidden-probe-hunt).
#
# Step 1 of the differential: establish that the clean-room reference and
# the repo interpreter agree on EVERY corpus program (valid and
# expected-fault) at the manifest seed. Any divergence is a finding to
# reconcile against the ABI text BEFORE the prove differential runs.
#
# Usage: scripts/hunt-crosscheck.sh [--corpus guests/hunt-corpus]
# Output: guests/hunt-corpus/crosscheck.csv + verdict line on stdout.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
CORPUS="guests/hunt-corpus"
while [ $# -gt 0 ]; do
  case "$1" in
    --corpus) CORPUS="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"

echo "== hunt-crosscheck: regenerating corpus (self-check) at $CORPUS"
python3 tools/refint/gencorpus.py "$CORPUS" || exit 1
python3 tools/refint/genlayout.py "$CORPUS" || exit 1

echo "== hunt-crosscheck: building rvrun"
cargo build --release --offline --locked -p normalize || exit 1
[ -x "$BIN/rvrun" ] || { echo "rvrun missing at $BIN/rvrun" >&2; exit 1; }

CSV="$CORPUS/crosscheck.csv"
printf 'name,category,valid,refint_status,rvrun_rc,rvrun_cycles,match\n' > "$CSV"
DIV=0; N=0; OKN=0
python3 - "$CORPUS" <<'EOF' > /tmp/hunt-entries.txt
import json, sys
for e in json.load(open(sys.argv[1] + "/manifest.json")):
    print(e["name"], e["category"], 1 if e["valid"] else 0, e["seed"],
          e["status"], e["output_hex"])
EOF
while read -r name category valid seed refst refhex; do
  N=$((N+1))
  ELF="$CORPUS/$name.elf"
  OUT=$("$BIN/rvrun" "$ELF" "$seed" --cycles 20000000 2>/tmp/hunt-rvrun.err)
  RC=$?
  CYC=$(grep -o 'cycles: [0-9]*' /tmp/hunt-rvrun.err | grep -o '[0-9]*' || true)
  if [ "$valid" = "1" ]; then
    if [ "$RC" = "0" ] && [ "$OUT" = "$refhex" ]; then
      MATCH=ok; OKN=$((OKN+1))
    else
      MATCH=DIVERGE; DIV=$((DIV+1))
      echo "DIVERGE $name: refint=$refst/$refhex rvrun_rc=$RC out=$OUT err=$(head -c200 /tmp/hunt-rvrun.err)" >&2
    fi
  else
    if [ "$RC" != "0" ]; then
      MATCH=ok-fault; OKN=$((OKN+1))
    else
      MATCH=DIVERGE; DIV=$((DIV+1))
      echo "DIVERGE $name: refint=$refst (expected fault) but rvrun ACCEPTED out=$OUT" >&2
    fi
  fi
  printf '%s,%s,%s,%s,%s,%s,%s\n' "$name" "$category" "$valid" "$refst" "$RC" "${CYC:-?}" "$MATCH" >> "$CSV"
done < /tmp/hunt-entries.txt
echo "hunt-crosscheck: $OKN/$N agree, $DIV divergences (csv: $CSV)"
if [ "$DIV" = "0" ]; then
  echo "hunt-crosscheck verdict: CLEAN — refint and rvrun agree on all $N corpus programs"
else
  echo "hunt-crosscheck verdict: $DIV DIVERGENCES — reconcile before proving"
fi
exit 0
