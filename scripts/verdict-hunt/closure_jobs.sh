#!/usr/bin/env bash
# closure_jobs.sh — verdict-hunt round 3: close the zero-region question
# + the output-heavy max-draw cells. One request, sequential stages.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
declare -a STAGES RCS
stage() { STAGES+=("$1"); echo ""; echo "##### STAGE $1 START $(date -u +%FT%TZ)"; }
fin() { local rc=$1; RCS+=("$rc"); echo "##### STAGE ${STAGES[-1]} END rc=$rc $(date -u +%FT%TZ)"; }

stage "H1-deadbyte-fib"
python3 scripts/verdict-hunt/deadbyte_map.py fibonacci; fin $?

stage "H2-forge-fib"
python3 scripts/verdict-hunt/forge_matrix.py fibonacci; fin $?

stage "I1-tfmax-proves"
mkdir -p /tmp/opencode/verdict-hunt-tfmax
python3 -c "import sys;sys.stdout.buffer.write(bytes.fromhex('cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2'))" > /tmp/opencode/verdict-hunt-tfmax/seed.bin
bash scripts/verdict-hunt/tfmax_run.sh; fin $?

echo ""
echo "##### SUMMARY $(date -u +%FT%TZ)"
fail=0
for i in "${!STAGES[@]}"; do
  rc="${RCS[$i]}"; [ "$rc" -ne 0 ] && fail=1
  echo "stage ${STAGES[$i]} rc=$rc"
done
echo "##### closure done fail=$fail"
exit $fail
