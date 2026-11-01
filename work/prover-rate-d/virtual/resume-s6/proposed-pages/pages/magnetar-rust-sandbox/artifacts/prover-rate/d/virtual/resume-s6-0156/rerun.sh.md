---
kind: evidence
---
# rerun.sh

```bash
#!/usr/bin/env bash
set -euo pipefail
# Execute from the repository root on this worker ref. No e20 operation.
export PATH="${CARGO_HOME:-/opt/cache/cargo}/bin:$PATH"
unset RUSTC_WRAPPER
export CARGO_TARGET_DIR="$PWD/target/virtual-s6-recheck"
out=${1:?fresh output directory}
mkdir -p "$out"
cargo build --release --offline --locked
cargo test --release --offline --locked --workspace
bash scripts/selfcheck.sh
python3 scripts/check-current-binding.py --out "$out/binding"
python3 artifacts/prover-rate/d/virtual/check-store-native.py --target "$CARGO_TARGET_DIR" --out "$out/native" --program guests/wide/w-store-parity.elf
bash artifacts/prover-rate/d/virtual/advance/run-native-projection.sh "$out/native" guests/wide/w-store-parity.elf
"$out/native/native-projection" --verify-lower "$out/native/input.bin" "$out/native/vk.bin" "$out/native/proof.bin" "$out/native/public.json"
```
