#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
source artifacts/verify-growth/growth-cost/repair/environment.sh
audit_fixture=target/growth-cost-baseline
if [[ ! -e "$audit_fixture/.git" ]]; then
    git worktree add --detach "$audit_fixture" 029e43bcc983da04005b29b2bae1dbf0cdec6ed7
fi
[[ $(git -C "$audit_fixture" rev-parse HEAD) == 029e43bcc983da04005b29b2bae1dbf0cdec6ed7 ]]
(cd "$audit_fixture" && cargo build --release --offline --locked)
audit_baseline=target/growth-cost-baseline/target/release
audit_repair=artifacts/verify-growth/growth-cost/repair
rustc --edition=2021 --crate-name repair_sumcheck --crate-type rlib -C opt-level=3 -C panic=abort \
 -L dependency="$audit_baseline/deps" \
 --extern mfield="$audit_baseline/libmfield.rlib" --extern mhash="$audit_baseline/libmhash.rlib" \
 crates/msumcheck/src/lib.rs -o "$audit_repair/librepair_sumcheck.rlib"
rustc --edition=2021 --crate-name repair_spartan --crate-type rlib -C opt-level=3 -C panic=abort \
 -L dependency="$audit_baseline/deps" -L dependency="$audit_repair" \
 --extern mfield="$audit_baseline/libmfield.rlib" --extern mhash="$audit_baseline/libmhash.rlib" \
 --extern mpoly="$audit_baseline/libmpoly.rlib" --extern msumcheck="$audit_repair/librepair_sumcheck.rlib" \
 crates/mspartan/src/lib.rs -o "$audit_repair/librepair_spartan.rlib"
rustc --edition=2021 -C opt-level=3 -C panic=abort \
 -L dependency="$audit_baseline/deps" -L dependency="$audit_repair" \
 --extern mfield="$audit_baseline/libmfield.rlib" --extern mhash="$audit_baseline/libmhash.rlib" \
 --extern mprove="$audit_baseline/libmprove.rlib" --extern mvm="$audit_baseline/libmvm.rlib" \
 --extern baseline_spartan="$audit_baseline/libmspartan.rlib" \
 --extern mspartan="$audit_repair/librepair_spartan.rlib" \
 "$audit_repair/vs_stage.rs" -o "$audit_repair/vs_stage"
