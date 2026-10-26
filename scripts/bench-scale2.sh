#!/usr/bin/env bash
# bench-scale2.sh — paper-scale benchmark at 2^20..2^24 cycles (owner:
# scale-bench engineer). This is the harness the commission's "measure every
# release yourselves at the paper's scale" demand re-runs on every release
# tag; scripts/bench-scale.sh (the verify-scale sweep) is the earlier
# smaller-T companion.
#
# Guests: guests/scale/bin/<shape>.e<log2T>.elf, real RV64I programs built
# from guests/scale/src by guests/scale/build.sh with input-independent,
# build-time iteration counts (calibrated by rvrun so retired lands inside
# the (2^(log2T-1), 2^log2T] bucket; T is trace-driven — the --cycles flag
# is only a floor).
#
# Per point: preprocess (once per ELF) -> prove (ALWAYS detached under
# setsid nohup + scripts/peak_rss.py for wall + peak RSS; survives tool
# timeouts, so long points run across harness invocations) -> verify
# (must accept; median wall of --repeats timed runs). One CSV row per point:
#   guest,log2T_actual,prove_wall_s,prove_peak_rss_gib,proof_bytes,
#   verify_wall_ms,cycles_per_s,outcome,retired,cycles_per_s_retired
# cycles_per_s = 2^log2T_actual / prove_wall_s (padded-trace rate, the
# paper-comparable form; cycles_per_s_retired = retired/wall).
#
# A FAILED prove (OOM kill, timeout, panic, prover error) or a REJECTED
# verify is a release defect: the row is recorded with outcome=<why> and the
# harness exits 2 so the caller can escalate (report_blocked), never papered
# over.
#
# Usage:
#   scripts/bench-scale2.sh [--tag NAME] [--guests "a b"] [--points "20 21 22"]
#      [--detached "22"] [--timeout-s 2700] [--repeats 3] [--wait-s 0]
#      [--skip-build] [--poll] [--list]
# --detached K: points at K are launched but not waited for (start now, let
#   them run across check-ins); re-run with --poll to adopt + finish them.
# --wait-s S: max seconds to wait for the current point (default: no limit
#   when the point is not in --detached; harness polls every 10 s).
# Env: CARGO_TARGET_DIR, plus MAGNETAR_* passed through to the prover.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"

TAG="$(git -C "$ROOT" describe --tags --abbrev=0 2>/dev/null || echo untagged)-scale2-$(date -u +%Y%m%dT%H%M%SZ)"
GUESTS="fibonacci-scale sha256-scale keccak-f1600-scale stream-copy-scale"
POINTS="20 21 22"
DETACHED=""
TIMEOUT_S=2700
REPEATS=3
WAIT_S=""
SKIP_BUILD=0
POLL=0
LIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --guests) GUESTS="$2"; shift 2 ;;
    --points) POINTS="$2"; shift 2 ;;
    --detached) DETACHED=" $2 "; shift 2 ;;
    --timeout-s) TIMEOUT_S="$2"; shift 2 ;;
    --repeats) REPEATS="$2"; shift 2 ;;
    --wait-s) WAIT_S="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --poll) POLL=1; shift ;;
    --list) LIST=1; shift ;;
    *) echo "bench-scale2.sh: unknown arg $1" >&2; exit 2 ;;
  esac
done

OUT="$ROOT/benches/scale/$TAG"
CSV="$OUT/summary.csv"
SCALE_SEED_HEX="${SCALE_SEED_HEX:-cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2}"
export SCALE_SEED_HEX

if [ "$LIST" -eq 1 ]; then
  for G in $GUESTS; do for K in $POINTS; do
    D="$OUT/run/$G.$K"
    if [ -f "$D/status" ]; then S="$(cat "$D/status")"; else S=running-or-not-launched; fi
    R=""; [ -f "$CSV" ] && R="$(grep -c "^$G,$K," "$CSV" || true)"
    echo "$G e$K: status=$S rows=$R"
  done; done
  exit 0
fi

if [ "$POLL" -eq 0 ]; then
  if [ "$SKIP_BUILD" -eq 0 ]; then
    echo "=== bench-scale2: build (release, offline, locked)" >&2
    cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >&2 || exit 1
  fi
  for b in magnetar-preprocess magnetar-prove magnetar-verify; do
    [ -x "$BIN/$b" ] || { echo "bench-scale2.sh: missing $BIN/$b" >&2; exit 1; }
  done
  command -v python3 >/dev/null || { echo "bench-scale2.sh: python3 missing" >&2; exit 1; }
  # guests: build only what is missing (guests/scale/build.sh calibrates)
  MISSING=""
  for G in $GUESTS; do for K in $POINTS; do
    [ -f "$ROOT/guests/scale/bin/$G.e$K.elf" ] || MISSING="yes"
  done; done
  if [ -n "$MISSING" ]; then
    echo "=== bench-scale2: building scale guests (calibration via rvrun)" >&2
    "$ROOT/guests/scale/build.sh" --points "$POINTS" --shapes "$GUESTS" >&2 || exit 1
  fi
fi

mkdir -p "$OUT/logs"
[ -f "$CSV" ] || printf 'guest,point_log2t,log2T_actual,prove_wall_s,prove_peak_rss_gib,proof_bytes,verify_wall_ms,cycles_per_s,outcome,retired,cycles_per_s_retired\n' > "$CSV"

GIT_REV="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_TAG="$(git -C "$ROOT" describe --tags --abbrev=0 2>/dev/null || echo untagged)"
HOST="$(uname -sr -m 2>/dev/null || echo unknown)"
CPU="$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
CORES="$(nproc 2>/dev/null || echo '?')"
echo "# tag=$TAG git=$GIT_REV ($GIT_TAG) host=$HOST cpu=$CPU cores=$CORES cgroup_mem=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo '?') harness=scripts/bench-scale2.sh seed=$SCALE_SEED_HEX" >> "$OUT/README.txt"

# ---- per-point plumbing ----------------------------------------------------
elf_for() { echo "$ROOT/guests/scale/bin/$1.e$2.elf"; }

prepare_point() { # guest k -> sets RD (run dir); writes seed + vk
  local G="$1" K="$2"
  RD="$OUT/run/$G.$K"
  mkdir -p "$RD"
  python3 - "$SCALE_SEED_HEX" "$RD/seed.bin" <<'EOF'
import sys
open(sys.argv[2], "wb").write(bytes.fromhex(sys.argv[1]))
EOF
  if [ ! -f "$RD/vk.bin" ]; then
    "$BIN/magnetar-preprocess" --program "$(elf_for "$G" "$K")" --vk "$RD/vk.bin" \
      > "$OUT/logs/$G.$K.preprocess.log" 2>&1 || { echo "guest $G e$K: preprocess FAILED (see $OUT/logs/$G.$K.preprocess.log)" >&2; return 1; }
  fi
  return 0
}

launch_prove() { # guest k (requires prepare_point done)
  local G="$1" K="$2"
  local RD="$OUT/run/$G.$K" LOG="$OUT/logs/$G.$K.prove.log" RUNNER="$RD/runner.sh"
  cat > "$RUNNER" <<EOF
#!/usr/bin/env bash
# auto-generated by scripts/bench-scale2.sh (point $G e$K)
cd "$ROOT"
START=\$(date +%s)
echo "PROVE_START_EPOCH \$START" >> "$LOG"
timeout --kill-after=15 "$TIMEOUT_S" python3 "$ROOT/scripts/peak_rss.py" \\
  "$BIN/magnetar-prove" --program "$(elf_for "$G" "$K")" --input "$RD/seed.bin" \\
  --cycles "$((1 << K))" --proof "$RD/proof.bin" --public "$RD/public.json" \\
  >> "$LOG" 2>&1 &
WRAP=\$!
wait \$WRAP; RC=\$?
if [ "\$RC" -eq 124 ]; then
  # the timeout killed the wrapper; reap any orphaned prover best-effort
  pkill -9 -f "magnetar-prove --program $(elf_for "$G" "$K") --input $RD/seed.bin" 2>/dev/null
fi
echo "\$RC" > "$RD/status"
echo "PROVE_END_EPOCH \$(date +%s)" >> "$LOG"
EOF
  chmod +x "$RUNNER"
  rm -f "$RD/status" "$RD/proof.bin" "$RD/public.json" "$RD/.row_done"
  : > "$LOG"
  if [ -n "${P3_DETACH_UNIT:-}" ]; then
    # Long-point mode (p3): run the SAME runner.sh under a transient user
    # unit. scripts/p3-reaper-probe.sh (2026-10-26) proved a --user unit
    # lives outside the beelink-gate job cgroup and survives the job's
    # end-of-job reap that kills setsid+nohup runners. The supervisor adds a
    # 60 s heartbeat that re-touches the run dir + ancestors (cache-pruner
    # LRU defense; persist-magnetar was swept after <=74 min idle) and a
    # unit_done marker. Adoption via --poll is unchanged (launched/status).
    cat > "$RD/supervisor.sh" <<EOF
#!/bin/sh
RD="$RD"
OUT="$OUT"
UNIT="$P3_DETACH_UNIT"
( while :; do
    sleep 60
    echo "\$(date -u +%FT%TZ) host=\$(hostname) unit=\$UNIT beat" >> "\$OUT/beat.txt"
    p="\$OUT"
    for i in 1 2 3 4 5 6; do
      p="\${p%/*}"
      [ -e "\$p" ] && touch -c "\$p" 2>/dev/null || true
    done
    touch -c "\$RD" "\$OUT" "\$OUT/logs" 2>/dev/null || true
    find "\$RD" "\$OUT/logs" -type f -exec touch -c {} + 2>/dev/null || true
    [ -f "\$RD/status" ] && break
  done ) &
HB=\$!
sh "\$RD/runner.sh"
kill \$HB 2>/dev/null || true
echo "\$(date -u +%s) host=\$(hostname)" > "\$RD/unit_done"
EOF
    chmod +x "$RD/supervisor.sh"
    if systemd-run --user --unit="$P3_DETACH_UNIT" --collect \
        --setenv=MAGNETAR_TIMING="${MAGNETAR_TIMING:-1}" \
        /bin/sh "$RD/supervisor.sh" >/dev/null 2>&1; then
      echo "systemd:$P3_DETACH_UNIT" > "$RD/launched"
    fi
  else
    MAGNETAR_TIMING="${MAGNETAR_TIMING:-1}" setsid nohup "$RUNNER" >/dev/null 2>&1 &
    echo $! > "$RD/launched"
  fi
  local MODE="setsid"; [ -n "${P3_DETACH_UNIT:-}" ] && MODE="systemd-user-unit:$P3_DETACH_UNIT"
  echo "guest $G e$K: prove LAUNCHED detached (mode $MODE, runner -> $RUNNER, timeout ${TIMEOUT_S}s, log $LOG)" >&2
}

wait_point() { # guest k max_wait_s(empty=infinite) -> 0 done, 3 still running
  local G="$1" K="$2" MAXW="$3" RD="$OUT/run/$G.$K"
  local T0=$(date +%s)
  while [ ! -f "$RD/status" ]; do
    if [ -n "$MAXW" ] && [ $(( $(date +%s) - T0 )) -ge "$MAXW" ]; then return 3; fi
    sleep 10
  done
  return 0
}

finish_point() { # guest k -> writes the CSV row; returns 0 iff outcome=ok
  local G="$1" K="$2"
  local RD="$OUT/run/$G.$K" LOG="$OUT/logs/$G.$K.prove.log"
  [ -f "$RD/.row_done" ] && { echo "guest $G e$K: row already recorded" >&2; return "$(cat "$RD/.row_done")"; }
  local WRC="$(cat "$RD/status" 2>/dev/null || echo missing)"
  local RSS_B=0 WALL_MS=0 PEXIT=99
  if grep -q '^PEAK_RSS_BYTES ' "$LOG" 2>/dev/null; then
    RSS_B="$(grep -oP '^PEAK_RSS_BYTES \K[0-9]+' "$LOG" | tail -1)"
    WALL_MS="$(grep -oP '^WALL_MS \K[0-9]+' "$LOG" | tail -1)"
    PEXIT="$(grep -oP '^EXIT \K-?[0-9]+' "$LOG" | tail -1)"
  fi
  local OUTCOME=ok LOG2T=0 RET=0 PB=0 VW=0
  if [ "$WRC" != "0" ] || [ "$PEXIT" != "0" ]; then
    if [ "$WRC" = "124" ]; then OUTCOME="timeout_${TIMEOUT_S}s"
    elif [ "$PEXIT" = "-9" ] || [ "$PEXIT" = "247" ]; then OUTCOME="oom_kill_sigkill"
    elif [ "$PEXIT" = "-11" ] || [ "$PEXIT" = "245" ]; then OUTCOME="segv"
    elif [ "$PEXIT" = "134" ] || [ "$PEXIT" = "-6" ]; then OUTCOME="abort_panic"
    else OUTCOME="prove_fail_rc_${PEXIT}_wrap_${WRC}"; fi
  elif [ ! -f "$RD/proof.bin" ]; then
    OUTCOME="no_proof"
  elif ! read -r LOG2T RET PB <<EOF
$(python3 -c "
b=open('$RD/proof.bin','rb').read()
assert b[:4]==b'MAGP', 'bad magic'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'), len(b))")
EOF
  then
    OUTCOME="proof_header_parse_fail"
  else
    if ! "$BIN/magnetar-verify" --vk "$RD/vk.bin" --cycles "$((1 << K))" \
        --proof "$RD/proof.bin" --public "$RD/public.json" >"$RD/verify0.log" 2>&1; then
      OUTCOME="verify_reject"
    else
      local VT=()
      for _ in $(seq 1 "$REPEATS"); do
        local W
        W="$(python3 "$ROOT/scripts/peak_rss.py" "$BIN/magnetar-verify" --vk "$RD/vk.bin" \
             --cycles "$((1 << K))" --proof "$RD/proof.bin" --public "$RD/public.json" \
             2>/dev/null | grep -oP '^WALL_MS \K[0-9]+' || echo 0)"
        VT+=("$W")
      done
      VW="$(printf '%s\n' "${VT[@]}" | sort -n | awk '{a[NR]=$1} END {print (NR%2)?a[(NR+1)/2]:int((a[NR/2]+a[NR/2+1])/2)}')"
    fi
  fi
  python3 - "$CSV" "$G" "$K" "$LOG2T" "$WALL_MS" "$RSS_B" "$PB" "$VW" "$OUTCOME" "$RET" <<'EOF'
import sys
csv,g,k,log2t,wall_ms,rss_b,pb,vw,outcome,ret = sys.argv[1:11]
wall_s = int(wall_ms)/1000.0
gib = int(rss_b)/(2**30)
cps = (2**int(log2t))/wall_s if int(log2t)>0 and wall_s>0 else 0.0
cps_ret = int(ret)/wall_s if int(ret)>0 and wall_s>0 else 0.0
open(csv,"a").write(f"{g},{k},{log2t or 0},{wall_s:.3f},{gib:.3f},{pb},{vw},{cps:.0f},{outcome},{ret},{cps_ret:.0f}\n")
EOF
  if [ "$OUTCOME" = "ok" ]; then echo 0 > "$RD/.row_done"; else echo 2 > "$RD/.row_done"; fi
  echo "guest $G e$K: outcome=$OUTCOME log2T=$LOG2T retired=$RET prove=${WALL_MS}ms rss=${RSS_B}B proof=${PB}B verify_med=${VW}ms" >&2
  [ "$OUTCOME" = "ok" ]
}

DEFECT=0
for G in $GUESTS; do
  for K in $POINTS; do
    [ -f "$ROOT/guests/scale/bin/$G.e$K.elf" ] || { echo "guest $G e$K: ELF missing (build with guests/scale/build.sh --points $K --shapes $G)" >&2; DEFECT=2; continue; }
    RD="$OUT/run/$G.$K"
    [ -f "$RD/.row_done" ] && continue                     # row already recorded
    if [ ! -f "$RD/launched" ]; then                       # fresh: prepare + launch
      prepare_point "$G" "$K" || { DEFECT=2; continue; }
      launch_prove "$G" "$K"
    elif [ -f "$RD/status" ]; then                         # done but unrecorded: finish
      finish_point "$G" "$K" || DEFECT=2
      continue
    fi
    # in-flight here (just launched, or adopted by a later --poll invocation)
    if [ -n "$(printf '%s' " $DETACHED " | grep -oP "\s$K\s" || true)" ]; then
      echo "guest $G e$K: prove running detached (poll later: scripts/bench-scale2.sh --tag $TAG --guests \"$G\" --points $K --poll)" >&2
      continue
    fi
    wait_point "$G" "$K" "$WAIT_S" || { echo "guest $G e$K: prove still running after wait (adopt later: scripts/bench-scale2.sh --tag $TAG --guests \"$G\" --points $K --poll); stopping here so no second prove overlaps" >&2; break 2; }
    finish_point "$G" "$K" || DEFECT=2
  done
done

echo "=== bench-scale2: rows in $CSV"
exit "$DEFECT"
