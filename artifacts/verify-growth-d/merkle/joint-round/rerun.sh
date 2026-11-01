#!/usr/bin/env bash
# The result directory and generated sources are siblings beneath joint-round.
# Uses the immutable baseline source, never the promoted production source.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
RESULT="${1:?usage: rerun.sh artifacts/verify-growth-d/merkle/joint-round/NEW_RESULT}"
test "$(dirname "$RESULT")" = artifacts/verify-growth-d/merkle/joint-round
mkdir "$RESULT"
unset RUSTC_WRAPPER
cargo build --release --offline --locked > "$RESULT/build.log" 2>&1
H=artifacts/verify-growth-d/merkle/joint-round
bash "$H/build-candidate.sh" "$H/baseline" > "$RESULT/baseline-build.log" 2>&1
python3 "$H/generate.py" --out "$RESULT-split" --prefix-cache --split-pair
bash "$H/build-candidate.sh" "$RESULT-split" > "$RESULT/split-build.log" 2>&1
python3 "$H/batch-seeds.py" --source "$RESULT-split" --out "$RESULT-batch" --direct-output
bash "$H/build-candidate.sh" "$RESULT-batch" > "$RESULT/batch-build.log" 2>&1
cmp "$H/baseline/candidate.elf" "$H/production-binding/candidate.elf"
cmp "$RESULT-batch/candidate.elf" "$H/batch-inline/candidate.elf"
python3 artifacts/verify-growth-d/merkle/representation/measure.py \
  --elf "$RESULT-batch/candidate.elf" --source-dir "$RESULT-batch" \
  --qemu --out "$RESULT/fresh"
python3 artifacts/verify-growth-d/merkle/representation/measure.py \
  --elf "$RESULT-batch/candidate.elf" --source-dir "$RESULT-batch" \
  --seeds artifacts/verify-growth-d/merkle/boundary-seeds.json --out "$RESULT/boundary"
python3 artifacts/verify-growth-d/merkle/representation/fips-candidate.py \
  --elf "$RESULT-batch/candidate.elf" --out "$RESULT/fips.json"
python3 artifacts/verify-growth-d/merkle/representation/control-taint.py \
  --elf "$RESULT-batch/candidate.elf" --out "$RESULT/control.json"
python3 artifacts/verify-growth-d/merkle/representation/proof-pair.py \
  --before "$H/baseline/candidate.elf" --after "$RESULT-batch/candidate.elf" \
  --seed 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --out "$RESULT/proofs"
python3 "$H/landlock-controls.py" --pair "$RESULT/proofs" \
  --before "$H/baseline/candidate.elf" --after "$RESULT-batch/candidate.elf" \
  --out "$RESULT/landlock"
printf '%s\n' 'MERKLE_JOINT_PARTIAL_PASS retired=16770-16772 strict4096fit=FAIL universal_feasibility=UNKNOWN'
