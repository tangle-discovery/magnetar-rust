#!/usr/bin/env bash
# Native rerun. The operator/root owns the frozen 2^20 performance artifact.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
export PATH="/home/agent/.cargo/bin:$PATH"
unset RUSTC_WRAPPER
tape_out="${1:-artifacts/proof-size/b/tape/recheck}"
test ! -e "$tape_out"
mkdir -p "$tape_out"
cargo build --release --offline --locked > "$tape_out/build.log" 2>&1
cargo test --release --offline --locked -p mprove --lib tape > "$tape_out/tape.log" 2>&1
cargo test --release --offline --locked -p msumcheck --lib > "$tape_out/compact.log" 2>&1
cargo test --release --offline --locked -p mspartan --lib > "$tape_out/spartan.log" 2>&1
python3 artifacts/proof-size/b/tape/audit.py > "$tape_out/source-audit.json"
python3 scripts/check-current-binding.py --out "$tape_out/current-binding" > "$tape_out/current-binding.log" 2>&1
python3 scripts/reference-fips.py --out "$tape_out/fips.json" > "$tape_out/fips.log" 2>&1
rustc --edition=2021 -C opt-level=3 -C panic=abort -L dependency=target/release/deps \
    --extern mprove=target/release/libmprove.rlib --extern mfield=target/release/libmfield.rlib \
    artifacts/proof-size/b/tape/native_tape_controls.rs -o "$tape_out/native-tape-control"
target/release/magnetar-preprocess --program guests/hot-cell-increment.elf --vk "$tape_out/other-vk.bin"
"$tape_out/native-tape-control" "$tape_out/current-binding/vk.bin" "$tape_out/current-binding/public.json" \
    "$tape_out/current-binding/proof.bin" "$tape_out/other-vk.bin" > "$tape_out/native-tape.log" 2>&1
set +e
BASH_ENV="$PWD/artifacts/proof-size/b/tape/selfcheck-guard.sh" \
    GUEST_ELF="$PWD/guests/fibonacci.elf" GUEST_ELF2="$PWD/guests/hot-cell-increment.elf" \
    bash scripts/selfcheck.sh > "$tape_out/selfcheck.log" 2>&1
tape_selfcheck_rc=$?
set -e
test "$tape_selfcheck_rc" -eq 77
python3 - "$tape_out" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
assert 'NATIVE_TAPE_F256_CONTROLS_PASS' in (p / 'native-tape.log').read_text()
assert 'NATIVE_CURRENT_BINDING_PASS' in (p / 'current-binding.log').read_text()
assert 'FIPS_GUESTS_PASS' in (p / 'fips.log').read_text()
log = (p / 'selfcheck.log').read_text()
assert 'FAIL ' not in log
assert 'PASS proof growth 2^12->2^14' in log
assert 'SELFCHECK_PARTIAL_E20_NOT_RERUN_REUSE_FROZEN_F1B9FCF' in log
print('TAPE_F256_DEVELOPMENT_GATES_PASS; SELFCHECK_PARTIAL_E20; established0')
PY
