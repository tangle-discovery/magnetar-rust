#!/usr/bin/env bash
# all_jobs.sh — verdict-hunt GATE CRUNCH batch: jobs A-D of
# benches/verdict-hunt/RUNBOOK.md in ONE gate request, sequential,
# every result printed to stdout with stage markers and per-stage rc.
# A stage failing does not stop the later stages; the summary at the
# end lists every rc. Exit code: nonzero iff any stage failed.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
declare -a STAGES RCS

stage() { STAGES+=("$1"); echo ""; echo "##### STAGE $1 START $(date -u +%FT%TZ)"; }
fin() { local rc=$1; RCS+=("$rc"); echo "##### STAGE ${STAGES[-1]} END rc=$rc $(date -u +%FT%TZ)"; }

stage "A1-build"
cargo build --release --offline --locked; rc=$?
echo "build rc=$rc"
fin $rc

stage "A2-crash-hunt"
ROOT=$PWD bash scripts/crash-hunt.sh --small; fin $?

stage "B1-sweep"
NONHALT_TIMEOUT_S=${NONHALT_TIMEOUT_S:-600} bash scripts/verdict-hunt/sweep.sh --cycles-floor-check; fin $?

stage "B2-tamper-fibonacci"
python3 scripts/verdict-hunt/tamper_depth.py fibonacci; fin $?

stage "B3-tamper-tape-flood"
python3 scripts/verdict-hunt/tamper_depth.py tape-flood; fin $?

stage "C1-v6-smoke"
bash scripts/v6-battery.sh --smoke --skip-build; fin $?

stage "C2-v6-odd-classes"
bash scripts/v6-battery.sh --classes "13 15" --shapes "tapeflood-scale" --skip-build; fin $?

stage "D-tf-max"
bash scripts/verdict-hunt/tf_max.sh; fin $?

echo ""
echo "##### SUMMARY $(date -u +%FT%TZ)"
fail=0
for i in "${!STAGES[@]}"; do
  rc="${RCS[$i]}"
  [ "$rc" -ne 0 ] && fail=1
  echo "stage ${STAGES[$i]} rc=$rc"
done
echo "##### all_jobs done fail=$fail"
exit $fail
