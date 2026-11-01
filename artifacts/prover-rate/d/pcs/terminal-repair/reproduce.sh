#!/usr/bin/env bash
# Exact repaired-terminal comparison; use a new directory within the workspace.
set -euo pipefail
if ! command -v cargo >/dev/null; then export PATH="/nix/profile/bin:$PATH"; fi
pcs_packet="$(cd "$(dirname "$0")" && pwd)"
pcs_repo="$(git -C "$pcs_packet" rev-parse --show-toplevel)"
pcs_out="$(realpath -m "${1:?provide a fresh output directory within this workspace}")"
mkdir "$pcs_out"
pcs_base="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["base"])' "$pcs_packet/source-manifest.json")"
git -C "$pcs_repo" worktree add --detach "$pcs_out/base-source" "$pcs_base" > "$pcs_out/base-worktree.log" 2>&1
python3 "$pcs_packet/materialize.py" "$pcs_out/joint-source" > "$pcs_out/joint-worktree.log" 2>&1
pcs_seed=2525252525252525252525252525252525252525252525252525252525252525
for pcs_arm in base joint; do
    cd "$pcs_out/$pcs_arm-source"
    export CARGO_TARGET_DIR="$pcs_out/$pcs_arm-target"
    env -u RUSTC_WRAPPER cargo build --release --offline --locked > "$pcs_out/$pcs_arm-build.log" 2>&1
    if [ "$pcs_arm" = joint ]; then env -u RUSTC_WRAPPER cargo test --workspace --release --offline --locked > "$pcs_out/joint-workspace.log" 2>&1; fi
    env -u RUSTC_WRAPPER bash scripts/selfcheck.sh > "$pcs_out/$pcs_arm-selfcheck.log" 2>&1
    python3 scripts/check-current-binding.py --out "$pcs_out/$pcs_arm-binding" --seed "$pcs_seed" > "$pcs_out/$pcs_arm-binding.log" 2>&1
    pcs_native=native-before-final
    if [ "$pcs_arm" = joint ]; then pcs_native=native-after; fi
    MAGNETAR_PCS_INVENTORY=1 python3 "$pcs_packet/native.py" --root "$PWD" --out "$pcs_out/$pcs_native" --seed "$pcs_seed" > "$pcs_out/$pcs_native.log" 2>&1
    python3 "$pcs_packet/assess-native.py" "$pcs_out/$pcs_native" >> "$pcs_out/$pcs_native.log"
done
rustc --edition=2021 -C opt-level=3 -C panic=abort -L "dependency=$CARGO_TARGET_DIR/release/deps" --extern "mprove=$CARGO_TARGET_DIR/release/libmprove.rlib" --extern "mpcs=$CARGO_TARGET_DIR/release/libmpcs.rlib" --extern "mfield=$CARGO_TARGET_DIR/release/libmfield.rlib" "$pcs_packet/inspect.rs" -o "$pcs_out/inspect"
"$pcs_out/inspect" "$pcs_out/native-after/verifier/vk.bin" "$pcs_out/native-before-final/verifier/proof.bin" "$pcs_out/native-after/verifier/proof.bin" > "$pcs_out/byte-accounting.log"
python3 "$pcs_packet/check-bytes.py" "$pcs_out" --out "$pcs_out/wire-ledger.json" --calibrate > "$pcs_out/python-wire-check.log"
python3 "$pcs_packet/inventory.py" "$pcs_out" > "$pcs_out/inventory.log"
python3 "$pcs_packet/calibrate-assessment.py" "$pcs_out/native-after" > "$pcs_out/assessor-calibration.log"
echo PCS_TERMINAL_REPAIR_REPRODUCTION_PASS
