#!/usr/bin/env bash
# p3-e22-detached.sh — e22 ladder row under a systemd user unit (operator
# directive 2026-10-26: reaper probe POSITIVE -> launch e22 detached).
#
# Row being produced: dietAB code at the rc2-main lineage, fibonacci-scale
# e22, seed 9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4, timeout 14400 s, tag
# s6-dietAB-e22, verify repeats 3 (harness default). rc2 (80acb51) changed
# VKs, so this row is re-derived at the rc2-rebased HEAD, not copied from
# rc1-era rows. Gates BEFORE launch (separate gate jobs, both must be green):
#   beelink-gate -- cargo test --offline --locked      (RC=0)
#   beelink-gate -- bash scripts/selfcheck.sh          (PASS=14 FAIL=0)
#
# Why a stable checkout: the gate gives each job its own ephemeral checkout
# (@N dirs vanish with the job; s30 lost a run dir that way), while paths
# directly under /home/drew/.cache/beelink-gate/github.com/ persist across
# jobs on the same host (s31 probe markers proved this). The 60 s supervisor
# heartbeat keeps the tree fresh against the LRU pruner (persist-magnetar
# was swept after <=74 min idle; fresh-mtime dirs survived every scan).
#
# Usage (gate jobs; check must land on the LAUNCH host or it reports
# HOST-SKEW — retry until hostname matches):
#   beelink-gate -- bash scripts/p3-e22-detached.sh launch
#   beelink-gate -- bash scripts/p3-e22-detached.sh check
#   beelink-gate -- bash scripts/p3-e22-detached.sh status   (light poll)
# Always exits 0: evidence over failure; every branch prints a P3E22- marker.
set -u
MODE="${1:-status}"
STABLE=/home/drew/.cache/beelink-gate/github.com/p3-e22
REPO="$STABLE/repo"
TAG=s6-dietAB-e22
G=fibonacci-scale
K=22
SEED=9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4
TMO=14400
OUT="$REPO/benches/scale/$TAG"
RD="$OUT/run/$G.$K"
LOG="$OUT/logs/$G.$K.prove.log"

if [ "$MODE" = launch ]; then
  echo "P3E22-MODE launch"
  echo "P3E22-HOST $(hostname)"
  SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "P3E22-JOBHEAD $SHA"
  mkdir -p "$STABLE" 2>/dev/null || { echo "P3E22-FAIL no-stable-dir"; exit 0; }
  if [ "${P3E22_FORCE_RELAUNCH:-0}" = 1 ]; then rm -rf "$REPO"; fi
  if [ ! -d "$REPO/.git" ]; then
    git clone --quiet "$PWD" "$REPO" 2>&1 | head -3 \
      || { echo "P3E22-FAIL clone"; exit 0; }
  else
    git -C "$REPO" fetch --quiet "$PWD" "+refs/*:refs/job/*" 2>/dev/null || true
  fi
  git -C "$REPO" checkout --detach --quiet "$SHA" 2>/dev/null \
    || { echo "P3E22-FAIL checkout $SHA"; exit 0; }
  echo "P3E22-STABLEHEAD $(git -C "$REPO" rev-parse HEAD)"
  cd "$REPO" || { echo "P3E22-FAIL cd"; exit 0; }
  export SCALE_SEED_HEX="$SEED"
  export P3_DETACH_UNIT="p3e22-s6-$(date -u +%Y%m%dT%H%M%S)"
  bash scripts/bench-scale2.sh --tag "$TAG" --guests "$G" --points "$K" \
    --detached "$K" --timeout-s "$TMO" 2>&1 | tail -25
  echo "P3E22-UNIT $P3_DETACH_UNIT"
  echo "$P3_DETACH_UNIT" > "$OUT/unit.txt"
  hostname > "$OUT/host.txt"
  git -C "$REPO" rev-parse HEAD > "$OUT/head.txt"
  sha256sum "$RD/seed.bin" "$RD/vk.bin" > "$OUT/identity.sums" 2>/dev/null || true
  cat "$OUT/identity.sums" 2>/dev/null
  sleep 3
  echo "P3E22-STATUS-AFTER-3S"
  systemctl --user status "$P3_DETACH_UNIT" --no-pager 2>&1 | head -12
  pgrep -af p3e22 2>/dev/null || echo "P3E22-NO-PGREP-MATCH"
  echo "P3E22-LAUNCH-DONE unit=$P3_DETACH_UNIT host=$(hostname) head=$(git rev-parse HEAD)"
  exit 0
fi

if [ "$MODE" = check ] || [ "$MODE" = status ]; then
  echo "P3E22-MODE $MODE"
  echo "P3E22-HOST $(hostname)"
  UNIT="$(cat "$OUT/unit.txt" 2>/dev/null || true)"
  LH="$(cat "$OUT/host.txt" 2>/dev/null || true)"
  HEAD="$(cat "$OUT/head.txt" 2>/dev/null || true)"
  echo "P3E22-UNIT ${UNIT:-missing} LAUNCHHOST ${LH:-missing} HEAD ${HEAD:-missing}"
  cat "$OUT/identity.sums" 2>/dev/null || true
  if [ -z "$UNIT" ] || [ -z "$LH" ]; then
    echo "P3E22-VERDICT NO-LAUNCH-MARKER (stable dir not shared, or launch never ran)"
    exit 0
  fi
  if [ "$(hostname)" != "$LH" ]; then
    echo "P3E22-VERDICT HOST-SKEW (unit lives on $LH; retry this job until hostname matches)"
    exit 0
  fi
  echo "P3E22-UNIT-STATUS"
  systemctl --user status "$UNIT" --no-pager 2>&1 | head -15
  echo "P3E22-HEARTBEAT (tail)"
  tail -5 "$OUT/beat.txt" 2>/dev/null || echo "P3E22-NO-HEARTBEAT"
  echo "P3E22-PROVE-LOG (tail)"
  tail -10 "$LOG" 2>/dev/null || echo "P3E22-NO-LOG"
  if [ "$MODE" = status ]; then
    [ -f "$RD/status" ] && echo "P3E22-STATUS $(cat "$RD/status")" || echo "P3E22-VERDICT RUNNING (no status yet)"
    exit 0
  fi
  if [ -f "$RD/status" ]; then
    echo "P3E22-STATUS $(cat "$RD/status") unit_done=$(cat "$RD/unit_done" 2>/dev/null || echo pending)"
    cd "$REPO" 2>/dev/null || { echo "P3E22-FAIL stable-repo-missing"; exit 0; }
    SCALE_SEED_HEX="$SEED" bash scripts/bench-scale2.sh --tag "$TAG" \
      --guests "$G" --points "$K" --timeout-s "$TMO" --poll --wait-s 60 2>&1 | tail -10
    echo "P3E22-ROWS"
    grep "^$G,$K," "$OUT/summary.csv" 2>/dev/null || echo "P3E22-NO-ROW"
    grep -q ",ok," <(grep "^$G,$K," "$OUT/summary.csv" 2>/dev/null) \
      && echo "P3E22-VERDICT ROW-LANDED-OK" \
      || echo "P3E22-VERDICT ROW-RECORDED-NOT-OK (see outcome column)"
  else
    echo "P3E22-VERDICT RUNNING (no status yet; heartbeat + log tails above)"
  fi
  exit 0
fi

echo "usage: $0 launch|check|status" >&2
exit 0
