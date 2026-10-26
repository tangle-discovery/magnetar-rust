#!/bin/sh
# p3 reaper-escape probe — convener decision 2026-10-26 (c): one cheap probe,
# record either way. Question: does `systemd-run --user` place a runner in its
# own user unit OUTSIDE the beelink-gate job's reap scope? Evidence so far
# (s30 state): gate receipts `reaped=3`/`reaped=4` killed setsid+nohup runners
# at job end; per-job cap ~2691 s; cache pruner LRU-evicts unknown dirs under
# github.com/. If this probe is POSITIVE it unblocks all long detached rows.
#
# Usage (two gate jobs, same host required for a valid verdict):
#   beelink-gate -- sh scripts/p3-reaper-probe.sh launch
#   beelink-gate -- sh scripts/p3-reaper-probe.sh check
# Verdict rules:
#   - check sees unit ACTIVE on the launch host -> ESCAPED (positive)
#   - check sees unit dead/failed on the launch host -> REAPED (negative)
#   - check lands on a different host -> HOST-SKEW (retry the pair once)
# Always exits 0: evidence over failure; every branch prints its own marker.

MODE=${1:-launch}
BASE=/home/drew/.cache/beelink-gate/github.com/p3-probe
mkdir -p "$BASE" 2>/dev/null || true

if [ "$MODE" = "launch" ]; then
  echo "P3RP-MODE launch"
  echo "P3RP-HOST $(hostname)"
  echo "P3RP-UID $(id -u)"
  echo "P3RP-XDG ${XDG_RUNTIME_DIR:-unset}"
  command -v systemd-run >/dev/null 2>&1 && echo "P3RP-SYSTEMD-RUN yes" || echo "P3RP-SYSTEMD-RUN no"
  pidof systemd >/dev/null 2>&1 && echo "P3RP-SYSTEMD-PID yes" || echo "P3RP-SYSTEMD-PID no"
  systemctl --user is-system-running 2>&1 || true

  cat > "$BASE/beat.sh" <<'EOF'
#!/bin/sh
i=0
while [ $i -lt 48 ]; do
  echo "$(hostname) beat $(date -u +%Y%m%dT%H%M%S)" >> /home/drew/.cache/beelink-gate/github.com/p3-probe/beat.txt
  sleep 30
  i=$((i+1))
done
echo "$(hostname) finished $(date -u +%Y%m%dT%H%M%S)" >> /home/drew/.cache/beelink-gate/github.com/p3-probe/beat.txt
EOF
  chmod +x "$BASE/beat.sh"

  UNIT="p3rp-$(date -u +%Y%m%dT%H%M%S)"
  echo "$UNIT" > "$BASE/unit.txt"
  hostname > "$BASE/host.txt"

  systemd-run --user --unit="$UNIT" --collect /bin/sh "$BASE/beat.sh" 2>&1
  sleep 3
  echo "P3RP-STATUS-AFTER-3S"
  systemctl --user status "$UNIT" --no-pager 2>&1 | head -12
  pgrep -af 'p3-probe/beat.sh' 2>/dev/null || echo "P3RP-NO-PGREP-MATCH"
  echo "P3RP-LAUNCH-DONE unit=$UNIT host=$(hostname)"
  exit 0
fi

if [ "$MODE" = "check" ]; then
  echo "P3RP-MODE check"
  echo "P3RP-HOST $(hostname)"
  UNIT=${2:-$(cat "$BASE/unit.txt" 2>/dev/null)}
  LAUNCHHOST=$(cat "$BASE/host.txt" 2>/dev/null) || LAUNCHHOST=""
  echo "P3RP-UNIT ${UNIT:-missing}"
  echo "P3RP-LAUNCHHOST ${LAUNCHHOST:-missing}"
  if [ -z "$UNIT" ]; then
    echo "P3RP-VERDICT NO-LAUNCH-MARKER (base not shared or launch never ran)"
    exit 0
  fi
  if [ -n "$LAUNCHHOST" ] && [ "$(hostname)" != "$LAUNCHHOST" ]; then
    echo "P3RP-VERDICT HOST-SKEW (unit lives on $LAUNCHHOST; retry the pair)"
    exit 0
  fi
  echo "P3RP-STATUS-NOW"
  systemctl --user status "$UNIT" --no-pager 2>&1 | head -15
  ISACTIVE=$(systemctl --user is-active "$UNIT" 2>/dev/null)
  echo "P3RP-IS-ACTIVE $ISACTIVE"
  if [ "$ISACTIVE" = "active" ] || pgrep -af 'p3-probe/beat.sh' >/dev/null 2>&1; then
    pgrep -af 'p3-probe/beat.sh' || echo "P3RP-PGREP-NO-MATCH (is-active carried the verdict)"
    echo "P3RP-VERDICT ESCAPED (process alive after launching job ended+reaped)"
    systemctl --user stop "$UNIT" 2>&1 || true
    echo "P3RP-CLEANUP stopped unit"
  else
    echo "P3RP-VERDICT REAPED-OR-DEAD (no p3rp process after job end)"
  fi
  echo "P3RP-HEARTBEAT"
  cat "$BASE/beat.txt" 2>/dev/null || echo "P3RP-NO-HEARTBEAT"
  rm -rf "$BASE" 2>/dev/null || true
  exit 0
fi

echo "usage: $0 launch|check" >&2
exit 0
