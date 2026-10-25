#!/usr/bin/env bash
# followup_jobs.sh — verdict-hunt round 2 (after gate 1792920652):
#   E  malleability dissection (the ACCEPTED zero-1KiB span at 255610)
#   E2 same on tape-flood (systematic?)
#   F  retry odd-class + max-draw tapeflood with rustup target install
#   G  tamper_depth rerun with corrected expectations (expect 0 findings)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
declare -a STAGES RCS
stage() { STAGES+=("$1"); echo ""; echo "##### STAGE $1 START $(date -u +%FT%TZ)"; }
fin() { local rc=$1; RCS+=("$rc"); echo "##### STAGE ${STAGES[-1]} END rc=$rc $(date -u +%FT%TZ)"; }

stage "E-mall-fibonacci"
python3 scripts/verdict-hunt/proof_malleability.py fibonacci; fin $?

stage "E2-mall-tape-flood"
python3 scripts/verdict-hunt/proof_malleability.py tape-flood; fin $?

stage "F1-rustup-target"
rustup target add riscv64imac-unknown-none-elf 2>&1 | tail -2; fin $?

stage "F2-v6-odd-classes"
bash scripts/v6-battery.sh --classes "13 15" --shapes "tapeflood-scale" --skip-build; fin $?

stage "F3-tf-max"
bash scripts/verdict-hunt/tf_max.sh; fin $?

stage "G1-tamper-fibonacci"
python3 scripts/verdict-hunt/tamper_depth.py fibonacci; fin $?

stage "G2-tamper-tape-flood"
python3 scripts/verdict-hunt/tamper_depth.py tape-flood; fin $?

echo ""
echo "##### SUMMARY $(date -u +%FT%TZ)"
fail=0
for i in "${!STAGES[@]}"; do
  rc="${RCS[$i]}"; [ "$rc" -ne 0 ] && fail=1
  echo "stage ${STAGES[$i]} rc=$rc"
done
echo "##### followup done fail=$fail"
exit $fail
