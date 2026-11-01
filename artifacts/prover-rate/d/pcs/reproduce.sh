#!/usr/bin/env bash
# Rebuild both arms into fresh target directories. Preserve all evidence.
set -euo pipefail
repo_root="$(git rev-parse --show-toplevel)"
pcs_src="$repo_root/artifacts/prover-rate/d/pcs"
pcs_out="$(realpath -m "${1:?provide a new output directory}")"
mkdir "$pcs_out"
git -C "$repo_root" worktree add --detach "$pcs_out/source" HEAD > "$pcs_out/worktree.log" 2>&1
joint_src="$pcs_out/source"
git -C "$joint_src" apply "$pcs_src/mprove-seam-final.patch" "$pcs_src/c3-integration-final.patch" "$pcs_src/current-binding-helper-final.patch"
export CARGO_TARGET_DIR="$pcs_out/base-target"
env -u RUSTC_WRAPPER cargo build --release --offline --locked > "$pcs_out/base-build.log" 2>&1
env -u RUSTC_WRAPPER bash scripts/selfcheck.sh > "$pcs_out/base-selfcheck.log" 2>&1
python3 scripts/check-current-binding.py --out "$pcs_out/base-binding" --seed 2525252525252525252525252525252525252525252525252525252525252525 > "$pcs_out/base-binding.log" 2>&1
python3 "$pcs_src/native.py" --root "$repo_root" --out "$pcs_out/before" --seed 2525252525252525252525252525252525252525252525252525252525252525 > "$pcs_out/before.log" 2>&1
python3 "$pcs_src/assess-native.py" "$pcs_out/before" >> "$pcs_out/before.log"
cd "$joint_src"
export CARGO_TARGET_DIR="$pcs_out/joint-target"
env -u RUSTC_WRAPPER cargo build --release --offline --locked > "$pcs_out/joint-build.log" 2>&1
env -u RUSTC_WRAPPER cargo test --workspace --release --offline --locked > "$pcs_out/joint-tests.log" 2>&1
env -u RUSTC_WRAPPER bash scripts/selfcheck.sh > "$pcs_out/joint-selfcheck.log" 2>&1
python3 scripts/check-current-binding.py --out "$pcs_out/joint-binding" --seed 2525252525252525252525252525252525252525252525252525252525252525 > "$pcs_out/joint-binding.log" 2>&1
MAGNETAR_PCS_INVENTORY=1 python3 "$pcs_src/native.py" --root "$joint_src" --out "$pcs_out/after" --seed 2525252525252525252525252525252525252525252525252525252525252525 > "$pcs_out/after.log" 2>&1
python3 "$pcs_src/assess-native.py" "$pcs_out/after" >> "$pcs_out/after.log"
rustc --edition=2021 -C opt-level=3 -C panic=abort -L "dependency=$CARGO_TARGET_DIR/release/deps" --extern "mprove=$CARGO_TARGET_DIR/release/libmprove.rlib" --extern "mpcs=$CARGO_TARGET_DIR/release/libmpcs.rlib" --extern "mfield=$CARGO_TARGET_DIR/release/libmfield.rlib" "$pcs_src/inspect.rs" -o "$pcs_out/inspect"
"$pcs_out/inspect" "$pcs_out/after/verifier/vk.bin" "$pcs_out/before/verifier/proof.bin" "$pcs_out/after/verifier/proof.bin" > "$pcs_out/byte-accounting.log"
echo PCS_ROUTE3_REPRODUCTION_PASS
