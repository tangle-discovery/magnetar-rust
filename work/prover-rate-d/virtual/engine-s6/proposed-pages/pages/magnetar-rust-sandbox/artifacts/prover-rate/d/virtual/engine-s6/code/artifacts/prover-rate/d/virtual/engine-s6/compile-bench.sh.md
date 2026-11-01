```bash
#!/usr/bin/env bash
set -euo pipefail
target_dir=${1:?frozen release target}
binary=${2:?output binary}
args=()
for crate in mprove mspartan mfield mhash mpoly mvm; do
 args+=(--extern "$crate=$target_dir/release/lib$crate.rlib")
done
rustc --edition=2021 -C opt-level=3 -C panic=abort -L "dependency=$target_dir/release/deps" "${args[@]}" artifacts/prover-rate/d/virtual/engine-s6/bench-vs.rs -o "$binary"
```
