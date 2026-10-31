#!/usr/bin/env bash
# Durable diagnostic on the exact detached root-budget + field + Shout tree.
set -euo pipefail
task_tree=/home/agent/workspace/review-current
task_artifacts=/home/agent/workspace/repo/artifacts/proof-size/run-j
export PATH=/opt/cache/cargo/bin:$PATH
export CARGO_BUILD_JOBS=4
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
cd "$task_tree"
git rev-parse HEAD > "$task_artifacts/current-source.txt"
cargo build --release --offline --locked > "$task_artifacts/current-build.log" 2>&1
cargo test --release --offline --locked -p mprove --lib --test memwire256_props --test memwire_stages256_props -- --test-threads=2 > "$task_artifacts/current-tests.log" 2>&1
bash scripts/selfcheck.sh > "$task_artifacts/current-selfcheck.log" 2>&1
python3 "$task_artifacts/measure-native-review.py" --repo "$task_tree" --out "$task_artifacts/native-current-small" --budget-frame section --threads 8 > "$task_artifacts/native-current-small.log" 2>&1
python3 "$task_artifacts/measure-native-review.py" --repo "$task_tree" --out "$task_artifacts/native-current-e20" --budget-frame section --guest guests/scale/bin/fibonacci-scale.e20.elf --cycles 1048576 --input-hex cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 --threads 8 > "$task_artifacts/native-current-e20.log" 2>&1
printf '%s\n' CURRENT_REPAIR_CHECKS_AND_E20_COMPLETE
