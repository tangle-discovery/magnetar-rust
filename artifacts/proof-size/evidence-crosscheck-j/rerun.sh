#!/usr/bin/env bash
# Fresh source-bound audit of RETAINED proofs. Never invokes a prover.
set -euo pipefail
task_here=$(cd "$(dirname "$0")" && pwd)
task_repo=$(git -C "$task_here" rev-parse --show-toplevel)
task_work=$task_repo/work/evidence-crosscheck-j
task_inputs=${1:-/home/agent/inputs}
mkdir -p "$task_work"
for task_spec in 'lead 6b6971a89a47d5c9ec1d52821b55b3d1952e544a' 'account 8ac6c207f4ca5cc43a4b2ed77c32c21a4da3eae3'; do
  read -r task_name task_commit <<< "$task_spec"
  git -C "$task_repo" cat-file -e "$task_commit^{commit}"
  if [[ ! -d $task_work/$task_name ]]; then
    git -C "$task_repo" worktree add --detach "$task_work/$task_name" "$task_commit"
  fi
done
if [[ ! -d $task_work/source ]]; then
  git -C "$task_repo" fetch "$task_work/account/artifacts/proof-size/accounting-current-j/source.bundle" HEAD
  git -C "$task_repo" worktree add --detach "$task_work/source" e14f523c8ff03f959c0762224bd338829e1e5637
fi
export PATH=/nix/profile/bin:/opt/cache/cargo/bin:$PATH
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
(cd "$task_work/source" && cargo build --release --offline --locked) > "$task_here/build.log" 2>&1
rustc --edition=2021 -O -C panic=abort "$task_work/lead/artifacts/proof-size/run-j/account-current-decode.rs" \
  --extern mprove="$task_work/source/target/release/libmprove.rlib" \
  --extern mpcs="$task_work/source/target/release/libmpcs.rlib" \
  -L dependency="$task_work/source/target/release/deps" -o "$task_here/decoder" > "$task_here/decoder-build.log" 2>&1
python3 "$task_here/audit.py" --lead "$task_work/lead" --account "$task_work/account" \
  --source "$task_work/source" --decoder "$task_here/decoder" --inputs "$task_inputs" > "$task_here/audit.log"
python3 "$task_here/calibrate.py" --lead "$task_work/lead" --account "$task_work/account" \
  --source "$task_work/source" --decoder "$task_here/decoder" --inputs "$task_inputs" > "$task_here/calibration.log"
cat "$task_here/audit.log" "$task_here/calibration.log"
