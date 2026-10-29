#!/usr/bin/env bash
# stage3-rungs.sh — the kkmem-class breadth rungs for STAGE 3 (the OHF
# fetch re-slice): fib e22 and keccak-f1600 e21 — the OHF-locked fork's
# rows. THE STAGE-3 PROJECTION: keccak-class (a_rom 12/13) STEPS
# l = log_t+13/14 -> log_t+12 (the unsliced 2^a_rom one-hot dies, ~2-4
# GiB of committed bits leave the packed g), so the keccak peak/proof
# drop hard; fib (a_rom=6) stays +12 with content 3,549 -> 3,497
# (near-flat). BOTH SIDES paired on the same host: HEAD (this worktree)
# and BASE 09536444 (rc20). Proves run DETACHED under setsid (survives
# gate requests); artifacts OUTSIDE the worktrees. RSS is the headline
# column; wall disclosed per run. The engine GDBG geom l= line is the
# l-at-the-rung authority.
# Usage: stage3-rungs.sh launch|poll [wait-s]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:?launch|poll}"
WAIT_S="${2:-9000}"
BASE_SHA="${STAGE3_BASE:-09536444}"
# PERSISTENT root (gate services run with ephemeral tmpfs /tmp — anything
# under /tmp dies with the service; the breadth-e22 convention is the
# shared /home/drew/.cache/beelink-gate tree, which detached runners and
# later poll requests can both reach).
OUTROOT="${STAGE3_OUT_ROOT:-/home/drew/.cache/beelink-gate/stage3-rungs}"
RUNG_TIMEOUT="${STAGE3_RUNG_TIMEOUT:-9000}"
BW="$OUTROOT/base-worktree"

echo "=== stage3-rungs $MODE base=$BASE_SHA wait=$WAIT_S out=$OUTROOT at $(date -u +%FT%TZ)"
mkdir -p "$OUTROOT/head" "$OUTROOT/base"

echo "== build HEAD into the PRIVATE target (the runners exec from here — the shared checkout churns under later gate requests)"
HT="$OUTROOT/head-target"
( cd "$ROOT" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$HT" cargo build --release --offline --locked ) >"$OUTROOT/head-build.log" 2>&1 || { tail -5 "$OUTROOT/head-build.log"; echo "stage3-rungs: HEAD BUILD FAILED"; exit 1; }
tail -1 "$OUTROOT/head-build.log"

if [ ! -d "$BW/.git" ]; then
  echo "== base worktree $BASE_SHA + build (isolated target)"
  # cold/shallow gate checkout: ensure the base object exists first
  if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
    git -C "$ROOT" fetch origin "$BASE_SHA" >>"$OUTROOT/base-wt.log" 2>&1 \
      || git -C "$ROOT" fetch --unshallow origin >>"$OUTROOT/base-wt.log" 2>&1 \
      || true
  fi
  git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null || { echo "stage3-rungs: base object $BASE_SHA not reachable"; exit 1; }
  git -C "$ROOT" worktree remove --force "$BW" >/dev/null 2>&1 || true
  git -C "$ROOT" worktree add --detach "$BW" "$BASE_SHA" >"$OUTROOT/base-wt.log" 2>&1 || { echo "stage3-rungs: base worktree FAILED"; exit 1; }
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" cargo build --release --offline --locked ) >"$OUTROOT/base-build.log" 2>&1 || { tail -5 "$OUTROOT/base-build.log"; echo "stage3-rungs: BASE BUILD FAILED"; exit 1; }
fi
tail -1 "$OUTROOT/base-build.log"

case "$MODE" in
launch)
  echo "== launch HEAD rungs (fib e22 + keccak e21, detached)"
  ( cd "$ROOT" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$HT" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-head --out-dir "$OUTROOT/head" \
      --guests "fibonacci-scale" --points "22" \
      --detached "22" --timeout-s "$RUNG_TIMEOUT" --repeats 3 --skip-build )
  ( cd "$ROOT" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$HT" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-head --out-dir "$OUTROOT/head" \
      --guests "keccak-f1600-scale" --points "21" \
      --detached "21" --timeout-s "$RUNG_TIMEOUT" --repeats 3 --skip-build )
  echo "== launch BASE rungs (rc15, detached)"
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-base --out-dir "$OUTROOT/base" \
      --guests "fibonacci-scale" --points "22" \
      --detached "22" --timeout-s 9000 --repeats 3 --skip-build )
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-base --out-dir "$OUTROOT/base" \
      --guests "keccak-f1600-scale" --points "21" \
      --detached "21" --timeout-s 9000 --repeats 3 --skip-build )
  echo "=== stage3-rungs: launched. Poll later with: stage3-rungs.sh poll $WAIT_S"
  ;;
poll)
  echo "== poll HEAD rungs"
  ( cd "$ROOT" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$HT" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-head --out-dir "$OUTROOT/head" \
      --guests "fibonacci-scale" --points "22" \
      --poll --wait-s "$WAIT_S" --timeout-s "$RUNG_TIMEOUT" --repeats 3 --skip-build )
  ( cd "$ROOT" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$HT" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-head --out-dir "$OUTROOT/head" \
      --guests "keccak-f1600-scale" --points "21" \
      --poll --wait-s "$WAIT_S" --timeout-s "$RUNG_TIMEOUT" --repeats 3 --skip-build )
  echo "== poll BASE rungs"
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-base --out-dir "$OUTROOT/base" \
      --guests "fibonacci-scale" --points "22" \
      --poll --wait-s "$WAIT_S" --timeout-s "$RUNG_TIMEOUT" --repeats 3 --skip-build )
  ( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" MAGNETAR_RSS=1 MAGNETAR_TIMING=1 \
      bash scripts/bench-scale2.sh --tag stage3-base --out-dir "$OUTROOT/base" \
      --guests "keccak-f1600-scale" --points "21" \
      --poll --wait-s "$WAIT_S" --timeout-s "$RUNG_TIMEOUT" --repeats 3 --skip-build )
  echo "== summaries"
  for side in head base; do
    echo "-- $side summary.csv:"; cat "$OUTROOT/$side/summary.csv" 2>/dev/null || echo "(none)"
  done
  echo "== prove stage/rss marks (tail)"
  for side in head base; do
    for f in "$OUTROOT/$side"/logs/*.prove.log; do
      [ -f "$f" ] || continue
      echo "-- $side $(basename "$f"):"
      grep -aE 'PEAK_RSS_BYTES|WALL_MS|^EXIT |Killed|oom|panic|GDBG geom' "$f" | tail -6 || true
    done
  done
  ;;
*) echo "stage3-rungs: unknown mode $MODE"; exit 2 ;;
esac
echo "=== stage3-rungs $MODE done at $(date -u +%FT%TZ)"
