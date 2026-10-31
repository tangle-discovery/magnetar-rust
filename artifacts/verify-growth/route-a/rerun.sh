#!/usr/bin/env bash
# From the frozen source checkout, after materializing the fenced code pages.
set -euo pipefail
cd "$(dirname "$0")/../../.."
source artifacts/verify-growth/route-a/env.sh
out=artifacts/verify-growth/route-a
bash "$out/check.sh"
python3 "$out/source_order.py" > "$out/source-order.log"
python3 "$out/reproduce.py" > "$out/reproduce-main.log"
for item in rc3:112c26573e242ca91f60ab1f885e1ca956c6faac rc4:2adaf6dbf3970e26cab0708dea9020fa56364544; do
  label=${item%%:*}; rev=${item#*:}
  if [ ! -e "$out/$label-source/.git" ]; then git worktree add --detach "$out/$label-source" "$rev"; fi
  (cd "$out/$label-source" && CARGO_BUILD_JOBS=2 cargo build --release --offline --locked) > "$out/$label-build.log" 2>&1
  python3 "$out/reproduce.py" "$out/$label-source" "$label" > "$out/reproduce-$label.log"
done
rustc --edition=2021 -O -C panic=abort "$out/mutate_round.rs" -L dependency=target/release/deps \
  --extern mfield="$(find target/release/deps -name 'libmfield-*.rlib' | head -1)" \
  --extern mhash="$(find target/release/deps -name 'libmhash-*.rlib' | head -1)" -o "$out/mutate-round"
python3 "$out/reproduce.py" "$out/rc4-source" cross > "$out/cross.log"
python3 "$out/reproduce.py" "$out/rc4-source" adaptive > "$out/adaptive.log"
cat "$out/tensor.log" "$out/cross.log" "$out/adaptive.log"
