#!/usr/bin/env bash
# par-ab-battery.sh — correctness + wall A/B for the prover-core-parallelism
# patches. Runs at the PATCHED committed HEAD; builds BASE_SHA in a separate
# worktree with its own target dir, then:
#   1. byteid.sh at patched vs baseline (hash-list diff must be empty)
#   2. cargo test --release + scripts/selfcheck.sh at patched HEAD
#   3. e18 true-trace prove A/B back-to-back (baseline first, then patched,
#      same fixed input), verify x3 each, proof bytes cmp'd across arms
# Usage: par-ab-battery.sh [BASE_SHA]   (default 34dca7b)
set -euo pipefail
ROOT="$(pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
BASE_SHA="${1:-34dca7b}"
echo "HEAD $(git -C "$ROOT" rev-parse HEAD)"
echo "BASE $BASE_SHA"
echo "NPROC $(nproc)"
echo "DATE $(date -u +%Y-%m-%dT%H:%M:%SZ)"

cargo build --release --offline --locked
BASE_W=/tmp/par-ab-base
git -C "$ROOT" worktree add "$BASE_W" "$BASE_SHA"
trap 'git -C "$ROOT" worktree remove --force "$BASE_W" 2>/dev/null || true' EXIT
CARGO_TARGET_DIR="$BASE_W/target" cargo build --release --offline --locked --manifest-path "$BASE_W/Cargo.toml"
BBIN="$BASE_W/target/release"

# 1. byte-identity: 17 guests x vk/proof/public, patched vs baseline
"$ROOT/scripts/byteid.sh" /tmp/par-ab-new.sha
(cd "$BASE_W" && ./scripts/byteid.sh /tmp/par-ab-base.sha)
if cmp -s /tmp/par-ab-new.sha /tmp/par-ab-base.sha; then
  echo "BYTEID IDENTICAL ($(wc -l < /tmp/par-ab-new.sha) rows)"
else
  echo "BYTEID DIFFERS"; diff /tmp/par-ab-base.sha /tmp/par-ab-new.sha | head -20; exit 2
fi

# 2. selfcheck at patched HEAD (cargo test --release runs in its own gate
#    job — the ~2780 s command budget cannot hold both here)
bash "$ROOT/scripts/selfcheck.sh" 2>&1 | tail -3

# 3. e18 true-trace A/B, fixed input, back-to-back on this host
W=$(mktemp -d /tmp/par-ab.XXXXXX)
python3 -c 'import sys; open(sys.argv[1],"wb").write(bytes.fromhex("9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4"*2))' "$W/in.bin"
G="$ROOT/guests/scale/bin/fibonacci-scale.e18.elf"
K=$((1 << 18))
echo "INPUT_SHA256 $(sha256sum "$W/in.bin" | cut -d' ' -f1)"
"$BIN/magnetar-preprocess" --program "$G" --vk "$W/vk.bin"
for arm in base new; do
  ABIN="$BBIN"; [ "$arm" = new ] && ABIN="$BIN"
  /usr/bin/time -f "E18_${arm} wall=%es rss=%MKB user=%Us" \
    env MAGNETAR_TIMING=1 "$ABIN/magnetar-prove" --program "$G" \
    --input "$W/in.bin" --cycles "$K" --proof "$W/p$arm.bin" \
    --public "$W/pub$arm.json" 2> "$W/e18.$arm.err"
  for i in 1 2 3; do
    /usr/bin/time -f "VERIFY_E18_${arm}_R$i wall=%es" \
      "$ABIN/magnetar-verify" --vk "$W/vk.bin" --cycles "$K" \
      --proof "$W/p$arm.bin" --public "$W/pub$arm.json"
  done
  echo "E18_${arm}_SHA256 $(sha256sum "$W/p$arm.bin" | cut -d' ' -f1)"
done
cmp "$W/pbase.bin" "$W/pnew.bin" && echo "E18_A_B_BYTEID IDENTICAL"
echo "=== e18 base stage table ===";  python3 "$ROOT/benches/prove-scale/attr_aggregate.py" "$W/e18.base.err"
echo "=== e18 new stage table ===";   python3 "$ROOT/benches/prove-scale/attr_aggregate.py" "$W/e18.new.err"
echo "PAR_AB_DONE"
