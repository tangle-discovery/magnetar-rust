#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../../.."
DEST="${1:?usage: rerun-s6.sh fresh-output-directory}"
D=artifacts/verify-growth-d/keccak/basis-s6
mkdir -p "$DEST"
unset RUSTC_WRAPPER
cargo build --release --offline --locked
rustc --edition 2021 -O -C panic=abort artifacts/verify-growth/recovery-a/keccak/native-run.rs --extern mvm=target/release/libmvm.rlib -L dependency=target/release/deps -o target/keccak-native-d
build_guest() {
  rustc --edition 2021 -C opt-level=3 -C target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb -C panic=abort -C code-model=small --target riscv64imac-unknown-none-elf -C link-arg=-Tguests/link.ld -C link-arg=--build-id=none "$1" -o "$2.raw.elf"
  target/release/normalize "$2.raw.elf" "$2.elf"
}
python3 "$D/basis-parity.py" --columns 0
build_guest "$D/basis-main.rs" "$DEST/identity"
cmp "$DEST/identity.elf" guests/keccak-f1600.elf
python3 "$D/basis-shear.py"
build_guest "$D/shear-main.rs" "$DEST/shear"
python3 "$D/basis-parity.py"
cp "$D/basis-main.rs" "$D/parity-main.rs"
build_guest "$D/parity-main.rs" "$DEST/parity"
if python3 "$D/basis-parity.py" --degraded >"$DEST/degraded.log" 2>&1; then
  echo 'FAIL: omitted inverse accepted'; exit 1
fi
for arm in identity shear parity; do
  case "$arm" in
    identity) source_file=guests/src/keccak-f1600/main.rs ;;
    shear) source_file="$D/shear-main.rs" ;;
    parity) source_file="$D/parity-main.rs" ;;
  esac
  python3 "$D/measure-fresh.py" --elf "$DEST/$arm.elf" --source "$source_file" --seeds "$D/fresh-seeds.json" --out "$DEST/$arm-counts" --qemu
done
python3 artifacts/verify-growth-d/keccak/continuation/check-symbolic.py --before guests/src/keccak-f1600/main.rs --after "$D/shear-main.rs" --out "$DEST/shear-symbolic.json"
python3 "$D/synth-linear.py" --out "$DEST/linear-search.json"
python3 "$D/joint-boundary.py" --out "$DEST/joint-search.json"
python3 "$D/rotated-basis.py" --out "$DEST/rotated-search.json"
python3 "$D/weighted-rotated.py" --out "$DEST/weighted-search.json"
python3 scripts/reference-fips.py --out "$DEST/fips.json"
python3 artifacts/verify-growth-d/keccak/continuation/proof-compare.py "$PWD/$DEST/before" guests/keccak-f1600.elf
python3 artifacts/verify-growth-d/keccak/continuation/proof-compare.py "$PWD/$DEST/shear" "$DEST/shear.elf"
echo 'KECCAK_S6_DIAGNOSTIC_PASS incumbent4759 shear4759 parity5173 strict4096fit=FAIL universal_feasibility=UNKNOWN'
