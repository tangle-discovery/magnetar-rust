#!/usr/bin/env bash
# followups-e22.sh — the kkmem e22 BASE-side rung (rc21 = 9c8965e5) as a
# DETACHED prove under the persistent gate tree (the one-request breadth
# script dies at the 2700s hold cap: the rc21 e22 keccak prove is
# ~3700s wall). launch: build the base worktree + start the prove under
# setsid; poll: wait for the runner to finish and print the four numbers
# (same seed/flags as stage3-breadth-one.sh, so the HEAD side's numbers
# pair directly).
# Usage: followups-e22.sh launch|poll [wait-s]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:?launch|poll}"
WAIT_S="${2:-2400}"
BASE_SHA="${STAGE3_BASE:-9c8965e5}"
OUTROOT="/home/drew/.cache/beelink-gate/followups-e22"
BW="$OUTROOT/base-worktree"
GUEST=keccak-f1600-scale
K=22
SEED=cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2
mkdir -p "$OUTROOT"

echo "=== followups-e22 $MODE base=$BASE_SHA host=$(hostname) at $(date -u +%FT%TZ)"
if [ "$MODE" != launch ] && [ ! -d "$OUTROOT" ]; then
  echo "WRONG HOST (no $OUTROOT here): retry the request until it lands on the launching host"
  exit 4
fi
if [ "$MODE" = launch ]; then
  if [ -f "$OUTROOT/DONE" ]; then
    echo "already DONE (see poll)"
    exit 0
  fi
  if [ ! -x "$BW/target/release/magnetar-prove" ]; then
    echo "== base worktree $BASE_SHA + build (persistent, isolated target)"
    if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
      git -C "$ROOT" fetch origin "$BASE_SHA" >>"$OUTROOT/wt.log" 2>&1 || true
    fi
    git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null || { echo "base object not reachable"; exit 1; }
    git -C "$ROOT" worktree remove --force "$BW" >/dev/null 2>&1 || true
    git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
    git -C "$ROOT" worktree add --detach "$BW" "$BASE_SHA" >>"$OUTROOT/wt.log" 2>&1 || { echo "worktree FAILED"; exit 1; }
    ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
        cargo build --release --offline --locked ) >"$OUTROOT/build.log" 2>&1 \
      || { tail -5 "$OUTROOT/build.log"; echo "BASE BUILD FAILED"; exit 1; }
  fi
  tail -1 "$OUTROOT/build.log" 2>/dev/null || true
  echo "== preprocess + launch the detached prove"
  printf '%s' "$SEED" > "$OUTROOT/seed.hex"
  python3 -c "open('$OUTROOT/seed.bin','wb').write(bytes.fromhex(open('$OUTROOT/seed.hex').read().strip()))"
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
      "$BW/target/release/magnetar-preprocess" --program "$BW/guests/scale/bin/$GUEST.e$K.elf" \
      --vk "$OUTROOT/vk.bin" >/dev/null 2>&1 ) || { echo "preprocess FAILED"; exit 1; }
  cat > "$OUTROOT/runner.sh" <<EOF
#!/usr/bin/env bash
cd "$BW"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" MAGNETAR_THREADS=6 MAGNETAR_TIMING=1 MAGNETAR_MOSAIC_DEBUG=1 \\
  python3 "$BW/scripts/peak_rss.py" "$BW/target/release/magnetar-prove" \\
  --program "$BW/guests/scale/bin/$GUEST.e$K.elf" --input "$OUTROOT/seed.bin" \\
  --cycles $((1 << K)) --proof "$OUTROOT/proof.bin" --public "$OUTROOT/public.json" \\
  > "$OUTROOT/prove.log" 2>&1
echo \$? > "$OUTROOT/prove.rc"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" MAGNETAR_TIMING=1 \\
  "$BW/target/release/magnetar-verify" --vk "$OUTROOT/vk.bin" --cycles $((1 << K)) \\
  --proof "$OUTROOT/proof.bin" --public "$OUTROOT/public.json" > "$OUTROOT/verify.log" 2>&1
echo \$? > "$OUTROOT/verify.rc"
touch "$OUTROOT/DONE"
EOF
  chmod +x "$OUTROOT/runner.sh"
  rm -f "$OUTROOT/DONE" "$OUTROOT/prove.rc"
  setsid nohup "$OUTROOT/runner.sh" >/dev/null 2>&1 &
  echo "launched pid=$! (poll later with: followups-e22.sh poll $WAIT_S)"
  exit 0
fi
if [ "$MODE" != poll ]; then echo "unknown mode $MODE"; exit 2; fi
echo "== waiting up to ${WAIT_S}s for the detached prove"
W=0
while [ $W -lt "$WAIT_S" ]; do
  [ -f "$OUTROOT/DONE" ] && break
  sleep 20; W=$((W + 20))
done
if [ ! -f "$OUTROOT/DONE" ]; then
  if [ -f "$OUTROOT/prove.rc" ]; then
    echo "runner finished WITHOUT DONE (rc=$(cat "$OUTROOT/prove.rc")): "
    cat "$OUTROOT/prove.log" 2>/dev/null | tail -5
    exit 5
  fi
  echo "STILL RUNNING after ${WAIT_S}s (prove tail):"
  tail -3 "$OUTROOT/prove.log" 2>/dev/null || true
  exit 3
fi
echo "prove rc=$(cat "$OUTROOT/prove.rc" 2>/dev/null)"
grep -aE "WALL_MS|CPU_MS|PEAK_RSS_BYTES|GDBG geom" "$OUTROOT/prove.log" | tail -4
echo "proof_bytes=$(stat -c%s "$OUTROOT/proof.bin" 2>/dev/null)"
echo "verify rc=$(cat "$OUTROOT/verify.rc" 2>/dev/null): $(grep -ac ACCEPT "$OUTROOT/verify.log" 2>/dev/null) ACCEPT lines"
echo "=== followups-e22 $MODE done at $(date -u +%FT%TZ)"
