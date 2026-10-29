#!/usr/bin/env bash
# stage3-breadth-one.sh — ONE breadth measurement entirely inside ONE gate
# request (no detached runners, no cross-request state, no host pinning):
# build the requested side into a PRIVATE target, preprocess, prove at the
# requested scale, verify, and print the four numbers (wall / peak RSS /
# proof bytes / the engine's GDBG geom l= line — the l-at-the-rung
# authority for the OHF fork row).
# Usage: stage3-breadth-one.sh <head|base> <guest> <k>
#   head: this worktree (stage-3 HEAD)   base: 09536444 (rc20) worktree
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDE="${1:?head|base}"; G="${2:?guest}"; K="${3:?k}"
BASE_SHA="${STAGE3_BASE:-09536444}"
W="/tmp/opencode/stage3-one-$$"; mkdir -p "$W"
case "$SIDE" in
  head) B="$ROOT"; TGT="${STAGE3_HEAD_TGT:-/tmp/opencode/stage3-one-head-target}" ;;
  base)
    B="/tmp/opencode/stage3-one-base"
    git -C "$ROOT" worktree remove --force "$B" >/dev/null 2>&1 || true
    git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
    git -C "$ROOT" worktree add --detach "$B" "$BASE_SHA" >/dev/null 2>&1
    TGT="/tmp/opencode/stage3-one-base-target" ;;
  *) echo "bad side $SIDE" >&2; exit 2 ;;
esac
cd "$B"
echo "== build $SIDE ($G e$K) into $TGT"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$TGT" cargo build --release --offline --locked \
  >"$W/build.log" 2>&1 || { tail -5 "$W/build.log"; echo "BUILD FAILED $SIDE"; exit 1; }
BIN="$TGT/release"
ELF="$B/guests/scale/bin/$G.e$K.elf"
[ -f "$ELF" ] || { echo "missing $ELF"; exit 1; }
printf '%s' cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 > "$W/s.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/s.hex').read().strip()))"
env MAGNETAR_THREADS=6 "$BIN/magnetar-preprocess" --program "$ELF" --vk "$W/vk.bin" >/dev/null 2>&1
echo "== prove $SIDE $G e$K"
env MAGNETAR_THREADS=6 MAGNETAR_TIMING=1 MAGNETAR_MOSAIC_DEBUG=1 \
  python3 "$B/scripts/peak_rss.py" "$BIN/magnetar-prove" --program "$ELF" \
  --input "$W/seed.bin" --cycles "$((1 << K))" --proof "$W/proof.bin" \
  --public "$W/public.json" > "$W/prove.log" 2>&1 || { tail -8 "$W/prove.log"; echo "PROVE FAILED $SIDE"; exit 1; }
env MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles "$((1 << K))" \
  --proof "$W/proof.bin" --public "$W/public.json" > "$W/verify.log" 2>&1
grep -q ACCEPT "$W/verify.log" || { echo "VERIFY REJECTED"; exit 1; }
WALL=$(grep '^WALL_MS' "$W/prove.log" | tail -1 | cut -d' ' -f2)
CPU=$(grep '^CPU_MS' "$W/prove.log" | tail -1 | cut -d' ' -f2)
RSS=$(grep '^PEAK_RSS_BYTES' "$W/prove.log" | tail -1 | cut -d' ' -f2)
L=$(grep -oE 'GDBG geom l=[0-9]+' "$W/prove.log" | tail -1)
echo "STAGE3-BREADTH side=$SIDE guest=$G e$K wall_ms=$WALL cpu_ms=$CPU peak_rss_bytes=$RSS proof_bytes=$(stat -c%s "$W/proof.bin") verify_ms=$(grep '^WALL_MS' "$W/verify.log" | tail -1 | cut -d' ' -f2) $L"
git -C "$ROOT" worktree remove --force "$B" >/dev/null 2>&1 || true
