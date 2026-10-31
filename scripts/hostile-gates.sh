#!/usr/bin/env bash
# Native acceptance, codec and inherited hostile controls; no performance tuning.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:?usage: hostile-gates.sh NEW_OUTPUT_DIRECTORY}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
cd "$ROOT"
measure() {
  local name="$1"
  shift
  python3 scripts/hostile-verifier.py command --out "$OUT/$name" --command "$@" > "$OUT/$name.log" 2>&1
}
measure build cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml"
python3 scripts/hostile-verifier.py matrix --out "$OUT/matrix" > "$OUT/matrix.log" 2>&1
measure selfcheck bash -c 'cd "$1" && GUEST_ELF=$PWD/guests/fibonacci.elf bash scripts/selfcheck.sh' -- "$ROOT"
measure current-binding python3 "$ROOT/scripts/check-current-binding.py" --out "$OUT/current-binding-native" --seed 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
measure continuity cargo test -p mprove --release --offline --locked --manifest-path "$ROOT/Cargo.toml" --lib c3::tests::records_counter_splice_preserving_xor_is_rejected_by_continuity -- --exact --nocapture
measure json-tests cargo test -p mprove --release --offline --locked --manifest-path "$ROOT/Cargo.toml" --lib public_json::tests
measure wire-tests cargo test -p mprove --release --offline --locked --manifest-path "$ROOT/Cargo.toml" --lib wire::tests
printf 'HOSTILE_GATES_PASS\n'
