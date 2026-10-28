#!/usr/bin/env bash
# stage2-base-rungs.sh — the rc16 BASE side of the stage-2 rungs, FOREGROUND
# (one gate request; detached runners get reaped when the gate service
# exits, and per-invocation summary.csv rewrites lose rows — this prints
# the four numbers straight to stdout and never detaches).
# Rows: fibonacci-scale e22 + keccak-f1600-scale e21 at BASE f9944305 (rc16).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE_SHA="${STAGE2_BASE:-f9944305}"
OUTROOT="${STAGE2_OUT_ROOT:-/home/drew/.cache/beelink-gate/stage2-rungs-fg}"
BW="$OUTROOT/base-worktree"
W="$OUTROOT/base-fg"; mkdir -p "$W"
SEED_HEX="c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"
THREADS=6

echo "=== stage2-base-rungs base=$BASE_SHA at $(date -u +%FT%TZ)"
if [ ! -x "$BW/target/release/magnetar-prove" ] || [ ! -f "$BW/.git" ]; then
  if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
    git -C "$ROOT" fetch origin "$BASE_SHA" >>"$OUTROOT/basefg.log" 2>&1 || true
  fi
  git -C "$ROOT" worktree prune >>"$OUTROOT/basefg.log" 2>&1 || true
  rm -rf "$BW"
  git -C "$ROOT" worktree add --detach "$BW" "$BASE_SHA" >>"$OUTROOT/basefg.log" 2>&1 || { echo "BASE-WT-FAIL"; exit 1; }
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" cargo build --release --offline --locked ) >>"$OUTROOT/basefg.log" 2>&1 || { echo "BASE-BUILD-FAIL"; exit 1; }
fi
printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$W/seed.bin"

row() { # <elf> <cycles> <tag>
  local ELF="$BW/$1"; local CYCLES="$2"; local TAG="$3"; local D="$W/$TAG"
  mkdir -p "$D"
  PSI=$(awk '/^some/ {print $2}' /proc/pressure/cpu 2>/dev/null || echo "?")
  echo "--- prove $TAG (psi=$PSI)"
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
      MAGNETAR_THREADS=$THREADS MAGNETAR_TIMING=1 MAGNETAR_RSS=1 \
      python3 "$ROOT/scripts/peak_rss.py" "$BW/target/release/magnetar-prove" \
      --program "$ELF" --input "$W/seed.bin" --cycles "$CYCLES" \
      --proof "$D/proof.bin" --public "$D/public.json" ) > "$D/prove.log" 2>&1 || { echo "PROVE-FAIL $TAG rc=$?"; tail -3 "$D/prove.log"; return 1; }
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
      "$BW/target/release/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" >/dev/null 2>&1 ) || { echo "PP-FAIL $TAG"; return 1; }
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
      "$BW/target/release/magnetar-verify" --vk "$D/vk.bin" --cycles "$CYCLES" \
      --proof "$D/proof.bin" --public "$D/public.json" ) > "$D/verify.log" 2>&1 || { echo "VERIFY-FAIL $TAG"; return 1; }
  grep -q ACCEPT "$D/verify.log" || { echo "NO-ACCEPT $TAG"; return 1; }
  local WALL RSS CPU VW
  WALL=$(grep -a '^WALL_MS' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  CPU=$(grep -a '^CPU_MS' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  RSS=$(grep -a '^PEAK_RSS_BYTES' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  VW=$(grep -a '^WALL_MS' "$D/verify.log" | tail -1 | cut -d' ' -f2)
  echo "BASE-ROW $TAG wall_ms=$WALL cpu_ms=$CPU peak_rss_bytes=$RSS proof_bytes=$(stat -c%s "$D/proof.bin") verify_ms=$VW psi=$PSI"
}

row "guests/scale/bin/fibonacci-scale.e22.elf" $((1<<22)) "fib22" || exit 1
row "guests/scale/bin/keccak-f1600-scale.e21.elf" $((1<<21)) "kec21" || exit 1
echo "=== stage2-base-rungs done at $(date -u +%FT%TZ)"
