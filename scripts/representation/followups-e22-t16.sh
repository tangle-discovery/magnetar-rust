#!/usr/bin/env bash
# followups-e22-t16.sh — the kkmem e22 row at MAGNETAR_THREADS=16 (the
# 6-thread rc21 base needs ~3,700s wall and cannot fit the gate's 2,700s
# hold cap; the detached-runner route is reaped by the gate's cgroup
# teardown). BOTH sides re-measured at the same thread count so the pair
# is self-consistent; CPU is thread-count-robust, wall is its own class
# (disclosed on the landing page — the e16/e18/e21 rows stay 6-thread).
# Usage: followups-e22-t16.sh <head|base>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDE="${1:?head|base}"
BASE_SHA="${STAGE3_BASE:-9c8965e5}"
W="/tmp/opencode/fu-e22-$$"; mkdir -p "$W"
case "$SIDE" in
  head) B="$ROOT"; TGT="/tmp/opencode/fu-e22-head-t16" ;;
  base)
    B="/tmp/opencode/fu-e22-base"
    git -C "$ROOT" worktree remove --force "$B" >/dev/null 2>&1 || true
    git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
    if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
      git -C "$ROOT" fetch origin "$BASE_SHA" >/dev/null 2>&1 || true
    fi
    git -C "$ROOT" worktree add --detach "$B" "$BASE_SHA" >/dev/null 2>&1
    TGT="/tmp/opencode/fu-e22-base-t16" ;;
  *) echo "bad side" >&2; exit 2 ;;
esac
cd "$B"
echo "== build $SIDE (16-thread row)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$TGT" cargo build --release --offline --locked >/dev/null 2>&1
BIN="$TGT/release"
ELF="$B/guests/scale/bin/keccak-f1600-scale.e22.elf"
printf '%s' cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 > "$W/s.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/s.hex').read().strip()))"
env MAGNETAR_THREADS=16 "$BIN/magnetar-preprocess" --program "$ELF" --vk "$W/vk.bin" >/dev/null 2>&1
echo "== prove $SIDE keccak e22 (16 threads)"
env MAGNETAR_THREADS=16 MAGNETAR_TIMING=1 MAGNETAR_MOSAIC_DEBUG=1 \
  python3 "$B/scripts/peak_rss.py" "$BIN/magnetar-prove" --program "$ELF" \
  --input "$W/seed.bin" --cycles $((1 << 22)) --proof "$W/proof.bin" \
  --public "$W/public.json" > "$W/prove.log" 2>&1
env MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles $((1 << 22)) \
  --proof "$W/proof.bin" --public "$W/public.json" > "$W/verify.log" 2>&1
grep -q ACCEPT "$W/verify.log" || { echo "VERIFY REJECTED"; exit 1; }
WALL=$(grep -a '^WALL_MS' "$W/prove.log" | tail -1 | cut -d' ' -f2)
CPU=$(grep -a '^CPU_MS' "$W/prove.log" | tail -1 | cut -d' ' -f2)
RSS=$(grep -a '^PEAK_RSS_BYTES' "$W/prove.log" | tail -1 | cut -d' ' -f2)
GDBG=$(grep -a 'GDBG geom' "$W/prove.log" | tail -1)
echo "FOLLOWUPS-E22-T16 side=$SIDE wall_ms=$WALL cpu_ms=$CPU peak_rss_bytes=$RSS proof_bytes=$(stat -c%s "$W/proof.bin") verify_ms=$(grep -a '^WALL_MS' "$W/verify.log" | tail -1 | cut -d' ' -f2) $GDBG"
