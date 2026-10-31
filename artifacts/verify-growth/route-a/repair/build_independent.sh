#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(cd -- "$here/../../../.." && pwd)
source "$here/environment.sh"
python3 "$here/prepare_prefix.py"
cd "$repo_root/.route-a-repair"
CARGO_TARGET_DIR="$repo_root/.target-route-a" CARGO_BUILD_JOBS=2 cargo build -p mfield -p mhash -p mpoly -p mspartan -p msumcheck -p mpcs -p marith -p mvm --release --offline --locked
args=()
for name in mfield mhash mpoly msumcheck mspartan mpcs marith mvm; do
  args+=(--extern "$name=$repo_root/.target-route-a/release/lib$name.rlib")
done
rustc --edition=2021 -O -C panic=abort "$here/independent.rs" -L "dependency=$repo_root/.target-route-a/release/deps" "${args[@]}" -o "$here/independent-bin"
