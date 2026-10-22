#!/usr/bin/env bash
# v6-battery.sh — the ruler-v6 mirror battery (owner: v6-battery engineer).
#
# Mirrors the hidden check's ruler v6 as a committed, re-runnable battery:
# for EACH size class 2^12, 2^14, 2^16, 2^18, 2^20 cycles, >= 3 DIFFERENT
# real-trace RV64I programs (three shapes: ALU loop = fibonacci-scale,
# load/store loop = memrotate-scale, branchy = branchy-scale) whose
# retired count lands inside (2^(K-1), 2^K] (re-confirmed with rvrun on the
# FRESH random input — the retired-count rule), then preprocess + prove
# --cycles 2^K + verify on each, classifying OK / clean-reject / CRASH
# (signal, panic, OOM kill, timeout, verify-reject).
#
# OUTPUT-HEAVY draws (2026-10-22, the disclosed crash axis): every class
# 2^12..2^16 ALSO runs tapeflood-scale — the tape-flood xorshift stream
# (ECALL-3, 8 B/word at ~11 retired cycles/word) at the class's output
# size (2^12 -> 2864 B/lq12 = the ABI max for that bucket, 2^14 -> 8 KiB/
# lq13 = the disclosed crash class, 2^16 -> 16 KiB/lq14) — spun into the
# bucket by build-time calibration. Outputs > 32 KiB are OUT of scope
# (declared gap tape-output-length-ceiling) and are never drawn here; the
# 2^20 rows may OOM (declared gap paper-scale-prover-memory) and record
# EXPECTED-CEILING, not crash.
#
# Guests are built like guests/scale: input-independent BUILD-TIME
# iteration counts calibrated by the committed rvrun tooling
# (guests/scale/build.sh, two-point linear fit, in-bucket confirmation).
#
# RAM discipline (shared 16 GiB cgroup): one big prove at a time. Any
# prove that may use > 6 GiB (classes >= 18, and tapeflood-scale at
# 2^14+ — 16 KiB@2^16 peaks ~8 GiB in pcs build_g) first waits until NO
# other RAM-heavy magnetar-prove is running (RSS > 2 GiB, scanned via
# /proc — no ps on this host; two settled samples 15 s apart).
#
# Output: benches/v6/<tag>/summary.csv (one row per program: class, shape,
# out bytes, retired, outcome, prove wall s, peak RSS MiB, proof B,
# verify ms, seed) and a verdict line "v6 battery verdict: ..." on stdout.
#
# Usage:
#   scripts/v6-battery.sh [--tag NAME] [--classes "12 14 16 18 20"]
#       [--shapes "fibonacci-scale memrotate-scale branchy-scale"]
#       [--smoke] [--skip-build] [--skip-guest-build] [--big-timeout-s N]
#       [--no-output-heavy]
# --smoke: class 2^12 only, all three shapes + the 2864 B output-heavy
#       draw (fast; decisive verdict line).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"

TAG="v6-$(date -u +%Y%m%dT%H%M%SZ)"
CLASSES="12 14 16 18 20"
SHAPES="fibonacci-scale memrotate-scale branchy-scale"
SMOKE=0
SKIP_BUILD=0
SKIP_GUEST_BUILD=0
BIG_TIMEOUT_S=3600
SMALL_TIMEOUT_S=900
OUTHEAVY=1
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --classes) CLASSES="$2"; shift 2 ;;
    --shapes) SHAPES="$2"; shift 2 ;;
    --smoke) SMOKE=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-guest-build) SKIP_GUEST_BUILD=1; shift ;;
    --big-timeout-s) BIG_TIMEOUT_S="$2"; shift 2 ;;
    --no-output-heavy) OUTHEAVY=0; shift ;;
    *) echo "v6-battery.sh: unknown arg $1" >&2; exit 2 ;;
  esac
done
[ "$SMOKE" -eq 1 ] && CLASSES="12"

# tapeflood-scale (the OUTPUT-HEAVY draw) is built/run at classes 12..16
TF_CLASSES="12 13 14 15 16"

OUT="$ROOT/benches/v6/$TAG"
CSV="$OUT/summary.csv"
mkdir -p "$OUT/logs"
[ -f "$CSV" ] || printf 'class_log2t,shape,shape_kind,out_bytes,retired,in_bucket,outcome,prove_wall_s,prove_peak_rss_mib,proof_bytes,verify_ms,seed_hex,log2T_actual\n' > "$CSV"

shape_kind() {
  case "$1" in
    fibonacci-scale) echo alu-loop ;;
    memrotate-scale) echo load-store-loop ;;
    stream-copy-scale) echo load-store-loop ;;
    branchy-scale) echo branchy ;;
    tapeflood-scale) echo output-heavy ;;
    *) echo other ;;
  esac
}

rows_for_class() { # K -> prints the shape list (incl. tapeflood when in scope)
  local K="$1" S TF=0
  for c in $TF_CLASSES; do [ "$c" = "$K" ] && TF=1; done
  if [ "$OUTHEAVY" -eq 1 ] && [ "$TF" -eq 1 ]; then
    printf '%s tapeflood-scale\n' "$SHAPES"
  else
    printf '%s\n' "$SHAPES"
  fi
}

# ---- build + guest preparation ---------------------------------------------
if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "=== v6 battery: build (release, offline, locked)" >&2
  cargo build --release --offline --locked >&2 || exit 1
fi
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "v6-battery.sh: missing $BIN/$b" >&2; exit 1; }
done
command -v python3 >/dev/null || { echo "v6-battery.sh: python3 missing" >&2; exit 1; }

if [ "$SKIP_GUEST_BUILD" -eq 0 ]; then
  MISSING=""
  for K in $CLASSES; do
    for S in $(rows_for_class "$K"); do
      [ -f "$ROOT/guests/scale/bin/$S.e$K.elf" ] || MISSING="yes"
    done
  done
  if [ -n "$MISSING" ]; then
    echo "=== v6 battery: building scale guests (rvrun calibration)" >&2
    BUILD_SHAPES="$SHAPES"
    NEED_TF=0
    for K in $CLASSES; do for c in $TF_CLASSES; do [ "$c" = "$K" ] && NEED_TF=1; done; done
    [ "$NEED_TF" -eq 1 ] && [ "$OUTHEAVY" -eq 1 ] && BUILD_SHAPES="$SHAPES tapeflood-scale"
    "$ROOT/guests/scale/build.sh" --points "$CLASSES" --shapes "$BUILD_SHAPES" >&2 || exit 1
  fi
fi

RVRUN="$BIN/rvrun"
[ -x "$RVRUN" ] || { echo "v6-battery.sh: missing $RVRUN" >&2; exit 1; }

# ---- shared-RAM discipline --------------------------------------------------
# any_big_prove_running: scan /proc (ps is absent on this host) for a
# magnetar-prove whose RSS already exceeds 2 GiB (small guest proves peak
# well under 1.5 GiB; a >6 GiB prove necessarily passes 2 GiB early). This
# keeps the battery from serializing against tiny proves (e.g. its own wide
# run) while still deferring to any RAM-heavy prove from any agent.
any_big_prove_running() {
  local p c rss dir
  for p in /proc/[0-9]*/cmdline; do
    c="$(tr '\0' ' ' < "$p" 2>/dev/null)" || continue
    case "$c" in
      *magnetar-prove*)
        dir="${p%/cmdline}"
        rss="$(awk '/^VmRSS:/ {print $2}' "$dir/status" 2>/dev/null || echo 0)"
        [ "${rss:-0}" -gt 2097152 ] && return 0
        ;;
    esac
  done
  return 1
}

wait_proves_quiet() { # max_wait_s -> 0 quiet (2 samples 15 s apart), 1 busy
  local MAXW="$1" T0=$(date +%s) quiet=0
  while :; do
    if any_big_prove_running; then
      quiet=0
    else
      quiet=$((quiet + 1))
      [ "$quiet" -ge 2 ] && return 0
    fi
    if [ $(( $(date +%s) - T0 )) -ge "$MAXW" ]; then return 1; fi
    sleep 15
  done
}

out_bytes_of() { # public.json -> emitted output bytes (0 if unreadable)
  python3 -c "
import json
try: print(len(json.load(open('$1'))['output']) // 2)
except Exception: print(0)" 2>/dev/null || echo 0
}

# ---- per-point run ----------------------------------------------------------
N_TOTAL=0; N_OK=0; N_REJECT=0; N_CRASH=0; N_CEIL=0; N_TF=0; N_TF_OK=0
for K in $CLASSES; do
  for S in $(rows_for_class "$K"); do
    N_TOTAL=$((N_TOTAL+1))
    [ "$S" = tapeflood-scale ] && N_TF=$((N_TF+1))
    ELF="$ROOT/guests/scale/bin/$S.e$K.elf"
    RD="$OUT/run/$S.e$K"; mkdir -p "$RD"
    LOG="$OUT/logs/$S.e$K.log"
    KIND="$(shape_kind "$S")"
    if [ ! -f "$ELF" ]; then
      echo "$K,$S,$KIND,0,0,NO,guest_elf_missing,0,0,0,0,,0" >> "$CSV"
      N_CRASH=$((N_CRASH+1)); echo "v6: $S e$K ELF MISSING" >&2; continue
    fi
    # fresh random 32-byte input for THIS run (recorded hex in the CSV)
    SEED_HEX="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    python3 - "$SEED_HEX" "$RD/seed.bin" <<'EOF'
import sys
open(sys.argv[2], "wb").write(bytes.fromhex(sys.argv[1]))
EOF
    # retired-count rule, re-measured with the FRESH input
    RET="$( "$RVRUN" "$ELF" "$SEED_HEX" --cycles $((1 << (K > 24 ? 24 : K + 4))) 2>&1 >/dev/null | grep -oP 'cycles: \K[0-9]+' | tail -1 || true )"
    IN="no"
    if [ -n "$RET" ]; then
      IN="$(python3 - "$K" "$RET" <<'EOF'
import sys
k, ret = int(sys.argv[1]), int(sys.argv[2])
print("yes" if 2**(k-1) < ret <= 2**k else "NO")
EOF
)"
    fi
    if [ "$IN" != yes ]; then
      echo "$K,$S,$KIND,0,${RET:-0},$IN,retired_out_of_bucket,0,0,0,0,$SEED_HEX,0" >> "$CSV"
      N_CRASH=$((N_CRASH+1)); echo "v6: $S e$K retired ${RET:-?} NOT in (2^$((K-1)), 2^$K] — battery defect row" >&2
      continue
    fi
    echo "== v6 $S e$K ($KIND): retired=$RET (fresh input $SEED_HEX)" | tee -a "$LOG"

    # preprocess
    timeout 300 "$BIN/magnetar-preprocess" --program "$ELF" --vk "$RD/vk.bin" >"$RD/pp.log" 2>&1
    RC=$?
    if [ "$RC" -ne 0 ]; then
      if [ "$RC" -ge 124 ] || grep -q 'panicked' "$RD/pp.log"; then
        echo "$K,$S,$KIND,0,$RET,yes,CRASH_preprocess_rc_$RC,0,0,0,0,$SEED_HEX,0" >> "$CSV"
        N_CRASH=$((N_CRASH+1)); echo "v6: $S e$K CRASH preprocess rc=$RC" | tee -a "$LOG"; cp "$RD/pp.log" "$OUT/logs/$S.e$K.pp.crash.log"; continue
      fi
      echo "$K,$S,$KIND,0,$RET,yes,clean_reject_preprocess_rc_$RC,0,0,0,0,$SEED_HEX,0" >> "$CSV"
      N_REJECT=$((N_REJECT+1)); echo "v6: $S e$K clean-reject preprocess rc=$RC" | tee -a "$LOG"; continue
    fi

    # RAM discipline for proves that may exceed 6 GiB:
    #  - every class >= 18 (true-trace ladders), and
    #  - the output-heavy tapeflood draws at 2^14+ (16 KiB@2^16 peaks
    #    ~8 GiB in pcs build_g on the output-length axis)
    # wait until no other RAM-heavy prove is running, keep one at a time.
    # A big row waits up to 60 min for the shared cgroup (memscale ladders
    # are long); only then does it record a deferred row.
    PROVE_TO="$SMALL_TIMEOUT_S"
    BIG_ROW=0
    if [ "$K" -ge 18 ]; then PROVE_TO="$BIG_TIMEOUT_S"; BIG_ROW=1; fi
    if [ "$S" = tapeflood-scale ] && [ "$K" -ge 14 ]; then PROVE_TO="$BIG_TIMEOUT_S"; BIG_ROW=1; fi
    if [ "$S" = tapeflood-scale ] && [ "$K" -ge 16 ]; then PROVE_TO="$BIG_TIMEOUT_S"; BIG_ROW=1; fi
    if [ "$BIG_ROW" -eq 1 ]; then
      if ! wait_proves_quiet 3600; then
        echo "$K,$S,$KIND,0,$RET,yes,deferred_ram_contention,0,0,0,0,$SEED_HEX,0" >> "$CSV"
        echo "v6: $S e$K DEFERRED (another magnetar-prove still running after 60 min)" | tee -a "$LOG"
        continue
      fi
      echo "v6: $S e$K RAM-clear (no other RAM-heavy magnetar-prove); starting big prove" | tee -a "$LOG"
    fi

    # prove (wall + peak RSS via the committed wrapper)
    timeout --kill-after=20 "$PROVE_TO" python3 "$ROOT/scripts/peak_rss.py" \
      "$BIN/magnetar-prove" --program "$ELF" --input "$RD/seed.bin" \
      --cycles "$((1 << K))" --proof "$RD/proof.bin" --public "$RD/public.json" \
      > "$RD/pr.log" 2>&1
    WRC=$?
    RSS_B=0; WALL_MS=0; PEXIT=99
    if grep -q '^PEAK_RSS_BYTES ' "$RD/pr.log" 2>/dev/null; then
      RSS_B="$(grep -oP '^PEAK_RSS_BYTES \K[0-9]+' "$RD/pr.log" | tail -1)"
      WALL_MS="$(grep -oP '^WALL_MS \K[0-9]+' "$RD/pr.log" | tail -1)"
      PEXIT="$(grep -oP '^EXIT \K-?[0-9]+' "$RD/pr.log" | tail -1)"
    fi
    rss_mib=$(( RSS_B / 1048576 ))
    if [ "$WRC" -ne 0 ] || [ "$PEXIT" -ne 0 ]; then
      OUTC="CRASH"
      if [ "$WRC" = 124 ]; then OUTC="CRASH_timeout_${PROVE_TO}s"
      elif [ "$PEXIT" = "-9" ] || [ "$PEXIT" = "137" ]; then
        OUTC="CRASH_oom_kill_sigkill"
        # OOM at bucket >= 2^19 is the DECLARED paper-scale-prover-memory
        # gap (prover RSS ~2x per trace doubling vs the 16 GiB cgroup,
        # owned by the memory ladder) — recorded, not a crash. Output-heavy
        # draws (classes <= 2^16, outputs <= 16 KiB) are within the fixed
        # axis's reach and stay CRASH at every size.
        if [ "$K" -ge 19 ]; then
          OUTC="expected_ceiling_oom_paper_scale_gap"; N_CEIL=$((N_CEIL+1))
        fi
      elif [ "$PEXIT" = "-11" ] || [ "$PEXIT" = "245" ]; then OUTC="CRASH_segv"
      elif [ "$PEXIT" = "-6" ] || [ "$PEXIT" = "134" ]; then OUTC="CRASH_abort"
      elif grep -q 'panicked' "$RD/pr.log"; then OUTC="CRASH_panic"
      else OUTC="clean_reject_prove_rc_${PEXIT}_wrap_${WRC}"; fi
      if [ "${OUTC#CRASH}" != "$OUTC" ]; then
        N_CRASH=$((N_CRASH+1)); cp "$RD/pr.log" "$OUT/logs/$S.e$K.prove.crash.log" 2>/dev/null || true
      elif [ "$OUTC" = expected_ceiling_oom_paper_scale_gap ]; then :
      else N_REJECT=$((N_REJECT+1)); fi
      echo "$K,$S,$KIND,0,$RET,yes,$OUTC,$(python3 -c "print(f'{$WALL_MS/1000:.1f}')"),$rss_mib,0,0,$SEED_HEX,0" >> "$CSV"
      echo "v6: $S e$K $OUTC (exit=$PEXIT wrap=$WRC wall=${WALL_MS}ms rss=${rss_mib}MiB)" | tee -a "$LOG"
      continue
    fi
    PB="$(stat -c %s "$RD/proof.bin" 2>/dev/null || echo 0)"
    OB="$(out_bytes_of "$RD/public.json")"

    # verify (single accepting run, wall ms)
    T0=$(date +%s%N)
    timeout 300 "$BIN/magnetar-verify" --vk "$RD/vk.bin" --cycles "$((1 << K))" \
      --proof "$RD/proof.bin" --public "$RD/public.json" > "$RD/vf.log" 2>&1
    VRC=$?
    T1=$(date +%s%N)
    VW=$(( (T1 - T0) / 1000000 ))
    LOG2T="$(python3 -c "
b=open('$RD/proof.bin','rb').read()
print(int.from_bytes(b[8:12],'little') if b[:4]==b'MAGP' else 0)" || echo 0)"
    if [ "$VRC" -ne 0 ]; then
      OUTC="CRASH_verify_reject_rc_$VRC"; N_CRASH=$((N_CRASH+1))
      cp "$RD/vf.log" "$OUT/logs/$S.e$K.verify.crash.log" 2>/dev/null || true
      echo "$K,$S,$KIND,$OB,$RET,yes,$OUTC,$(python3 -c "print(f'{$WALL_MS/1000:.1f}')"),$rss_mib,$PB,$VW,$SEED_HEX,$LOG2T" >> "$CSV"
      echo "v6: $S e$K $OUTC" | tee -a "$LOG"; continue
    fi
    N_OK=$((N_OK+1))
    [ "$S" = tapeflood-scale ] && N_TF_OK=$((N_TF_OK+1))
    echo "$K,$S,$KIND,$OB,$RET,yes,ok,$(python3 -c "print(f'{$WALL_MS/1000:.1f}')"),$rss_mib,$PB,$VW,$SEED_HEX,$LOG2T" >> "$CSV"
    echo "v6: $S e$K OK (retired=$RET out=${OB}B prove=$(python3 -c "print(f'{$WALL_MS/1000:.1f}')")s rss=${rss_mib}MiB proof=${PB}B verify=${VW}ms T=2^$LOG2T)" | tee -a "$LOG"
  done
done

echo "=== v6 battery: rows in $CSV"
echo "v6 battery verdict: $N_OK/$N_TOTAL OK ($N_TF_OK/$N_TF output-heavy), $N_CRASH crashes, $N_CEIL expected-ceiling ($N_REJECT clean-reject)"
[ "$N_CRASH" -eq 0 ] && [ "$N_OK" -eq "$((N_TOTAL - N_CEIL))" ]
