#!/usr/bin/env bash
# sumcheck-baseline.sh — attack-sumcheck baseline microbench (mission step 1).
#
# Stage walls for pcs:batch and vs:outer at the requested points of the
# fibonacci-scale guest, with the per-round and geometry instrumentation
# this attack needs:
#   MAGNETAR_TIMING=1        [c3-timing] stage walls (pcs:batch, vs:outer, ...)
#   MAGNETAR_VSR=1           [vsr] per-round vs:outer walls (instance/row/level)
#   MAGNETAR_ROUND_TIMING=1  [mpcs-round] per-round pcs:batch walls (bw:rK)
#   MAGNETAR_MOSAIC_DEBUG=1  PBATCH geometry (l, comps, claims, claim_weight;
#                            OFF by default since 2026-10-26: on base-class
#                            code =1 also runs heavy MLE scans in build_g and
#                            biases A/Bs; opt in with MOSAIC_DEBUG_LVL=1).
#   MAGNETAR_RSS=1           VmRSS/VmHWM at stage boundaries
#
# Each prove runs under a getrusage wrapper (wall + CPU-seconds + VmHWM),
# after wait_quiet (PSI some_avg10 < QUIET). One verify per point as a
# sanity gate (rows are about prove walls, not verify).
#
# Usage: scripts/sumcheck-baseline.sh [--points "16 18"] [--tag NAME]
# Env: CARGO_TARGET_DIR, QUIET (default 25), QUIET_MAX_S (default 1800),
#      SCALE_SEED_HEX (default = bench-scale2's fixed seed).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
GUEST=fibonacci-scale
POINTS="16 18"
TAG="baseline"
QUIET="${QUIET:-25}"
QUIET_MAX_S="${QUIET_MAX_S:-1800}"
SCALE_SEED_HEX="${SCALE_SEED_HEX:-cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2}"
while [ $# -gt 0 ]; do
  case "$1" in
    --points) POINTS="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    *) echo "sumcheck-baseline.sh: unknown arg $1" >&2; exit 2 ;;
  esac
done
OUT="$ROOT/benches/prove-rate/attack-sumcheck/$TAG"
mkdir -p "$OUT/logs"

wait_quiet() { # label
  local t0=$(date +%s) v
  while :; do
    v="$(awk '/^some avg10/{print int($4)}' /proc/pressure/cpu 2>/dev/null || echo 0)"
    [ "$v" -lt "$QUIET" ] && return 0
    if [ $(( $(date +%s) - t0 )) -ge "$QUIET_MAX_S" ]; then
      echo "wait_quiet($1): giving up after ${QUIET_MAX_S}s (psi=$v)" >&2; return 1
    fi
    sleep 15
  done
}

# rusage wrapper: wall ms, CPU-s (utime+stime of the child), VmHWM bytes.
runstat() { # <cmd...>  -> prints RUSAGE_WALL_MS/CPU_S/PEAK_RSS_BYTES/EXIT
  python3 - "$@" <<'EOF'
import os, resource, sys, time
cmd = sys.argv[1:]
t0 = time.monotonic()
pid = os.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
_, status, ru = os.wait4(pid, 0)
wall_ms = int((time.monotonic() - t0) * 1000)
print(f"RUSAGE_WALL_MS {wall_ms}")
print(f"RUSAGE_CPU_S {ru.ru_utime + ru.ru_stime:.3f}")
print(f"RUSAGE_PEAK_RSS_BYTES {ru.ru_maxrss * 1024}")
print(f"RUSAGE_EXIT {os.waitstatus_to_exitcode(status)}")
EOF
}

echo "=== sumcheck-baseline: build (HEAD $(git -C "$ROOT" rev-parse --short HEAD))"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" \
  || exit 1
for B in magnetar-prove magnetar-verify magnetar-preprocess; do
  [ -x "$BIN/$B" ] || { echo "missing $BIN/$B" >&2; exit 1; }
done

echo "=== host: cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //') cores=$(nproc) quota=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null) psi_now=$(awk '/^some avg10/{print $4}' /proc/pressure/cpu)"
echo "=== out: $OUT (seed $SCALE_SEED_HEX)"

for K in $POINTS; do
  RD="$OUT/run/$GUEST.e$K"
  mkdir -p "$RD"
  python3 - "$SCALE_SEED_HEX" "$RD/seed.bin" <<'EOF'
import sys
open(sys.argv[2], "wb").write(bytes.fromhex(sys.argv[1]))
EOF
  ELF="$ROOT/guests/scale/bin/$GUEST.e$K.elf"
  [ -f "$ELF" ] || { echo "missing $ELF (build with guests/scale/build.sh)" >&2; exit 1; }
  if [ ! -f "$RD/vk.bin" ]; then
    echo "=== preprocess $GUEST e$K"
    "$BIN/magnetar-preprocess" --program "$ELF" --vk "$RD/vk.bin" \
      > "$OUT/logs/$GUEST.e$K.preprocess.log" 2>&1 \
      || { echo "preprocess FAILED (see $OUT/logs/$GUEST.e$K.preprocess.log)" >&2; exit 1; }
  fi
  echo "=== prove $GUEST e$K (waiting for quiet first)"
  wait_quiet "prove e$K" || true
  : > "$OUT/logs/$GUEST.e$K.prove.log"
  # MOSAIC_DEBUG_LVL=off (default — the HONEST A/B mode): the prove env does
  # NOT set MAGNETAR_MOSAIC_DEBUG at all. On base-class code without commit
  # c839df5's gating, =1 additionally runs the heavy DUP-DIAG/STAGECLAIMVAL
  # MLE scans inside pcs:build_g (~200-390 s at e16) and BIASES any A/B
  # against that side. Set MOSAIC_DEBUG_LVL=1 only for geometry-only runs.
  MDL="${MOSAIC_DEBUG_LVL:-off}"
  MDENV=()
  if [ "$MDL" != "off" ]; then MDENV=("MAGNETAR_MOSAIC_DEBUG=$MDL"); fi
  MAGNETAR_TIMING=1 MAGNETAR_VSR=1 MAGNETAR_ROUND_TIMING=1 MAGNETAR_RSS=1 \
  "${MDENV[@]}" \
  runstat "$BIN/magnetar-prove" --program "$ELF" --input "$RD/seed.bin" \
      --cycles "$((1 << K))" --proof "$RD/proof.bin" --public "$RD/public.json" \
      >> "$OUT/logs/$GUEST.e$K.prove.log" 2>&1
  RC=$?
  echo "--- distilled e$K prove log:"
  grep -E "^\[c3-timing\]|^RUSAGE_|^PBATCH |^GDBG " "$OUT/logs/$GUEST.e$K.prove.log" \
    | tee "$OUT/logs/$GUEST.e$K.distilled.log"
  grep -E "^\[vsr\]" "$OUT/logs/$GUEST.e$K.prove.log" | head -40 \
    >> "$OUT/logs/$GUEST.e$K.distilled.log"
  grep -E "^\[mpcs-round\]" "$OUT/logs/$GUEST.e$K.prove.log" | head -45 \
    >> "$OUT/logs/$GUEST.e$K.distilled.log"
  [ $RC -eq 0 ] && [ -f "$RD/proof.bin" ] || { echo "prove FAILED rc=$RC" >&2; exit 1; }
  echo "--- vsr + round walls (full):"
  grep -E "^\[vsr\]" "$OUT/logs/$GUEST.e$K.prove.log"
  grep -E "^\[mpcs-round\]" "$OUT/logs/$GUEST.e$K.prove.log"
  echo "=== verify e$K (sanity)"
  "$BIN/magnetar-verify" --vk "$RD/vk.bin" --cycles "$((1 << K))" \
    --proof "$RD/proof.bin" --public "$RD/public.json" \
    > "$OUT/logs/$GUEST.e$K.verify.log" 2>&1 \
    || { echo "verify REJECTED (see $OUT/logs/$GUEST.e$K.verify.log)" >&2; exit 1; }
  echo "verify OK: $(tail -1 "$OUT/logs/$GUEST.e$K.verify.log")"
  echo "proof bytes: $(stat -c%s "$RD/proof.bin")"
done
echo "=== sumcheck-baseline: DONE (full logs: $OUT/logs)"
