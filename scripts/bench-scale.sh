#!/usr/bin/env bash
# bench-scale.sh — paper-scale scaling sweep (owner: benchmark engineer).
#
# The commission demands: "Measure every release yourselves against the
# paper's Tables 2 and 3 at the paper's scale (2^20 to 2^24 cycles) with a
# benchmark you build, commit and re-run on every release tag."
# This harness proves+verifies the C3 engine at controlled trace lengths
# T = 2^12 .. 2^20 using the bench-only guest `verify-scale` (retired =
# 27 + 6*a cycles for seed word0 = a; calibrated 2026-10-20, and the 6
# cycles/iteration matches the paper's counted-loop calibration note), plus
# the real workload sha256-merkle-path at its natural size (T=2^15).
#
# Per point it records: per-stage wall (MAGNETAR_TIMING=1), per-stage peak
# RSS (MAGNETAR_RSS=1 -> VmHWM), whole-process wall + peak RSS (rtime.py
# getrusage == /usr/bin/time -v ru_maxrss), proof bytes, retired cycles
# (proof header), verify wall (median of --repeats), proving rate padded
# (T/wall) and retired (retired/wall). Rows land only if the proof VERIFIES.
#
# Safety rails (honest-measurement rules, not workarounds): each prove runs
# under `timeout` (--timeout-s, default 2700 = 45 min); if the prover is
# killed or OOMs (cgroup 16 GiB on this host) the partial stage marks are
# kept and the row is recorded as unverified/killed with whatever wall the
# timer saw. After the sweep, an extrapolation (per-stage growth between the
# two largest completed points) projects the next point; run with
# --dry-extrapolate to only print the projection from existing results.
#
# Usage: scripts/bench-scale.sh [--tag NAME] [--points "12 14 16 18 20"]
#         [--merkle 1|0] [--repeats N] [--timeout-s S] [--skip-build]
#         [--dry-extrapolate]
# Env: CARGO_TARGET_DIR, plus MAGNETAR_* passed through to the prover.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"

TAG="$(git -C "$ROOT" describe --tags --abbrev=0 2>/dev/null || echo untagged)-scale-$(date -u +%Y%m%dT%H%M%SZ)"
POINTS="12 14 16 18 20"
MERKLE=1
VERIFIES=5
TIMEOUT_S=2700
SKIP_BUILD=0
DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --points) POINTS="$2"; shift 2 ;;
    --merkle) MERKLE="$2"; shift 2 ;;
    --repeats) VERIFIES="$2"; shift 2 ;;
    --timeout-s) TIMEOUT_S="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --dry-extrapolate) DRY=1; shift ;;
    *) echo "bench-scale.sh: unknown arg $1" >&2; exit 2 ;;
  esac
done

if [ "$DRY" -eq 1 ]; then
  OUT="$ROOT/benches/$TAG"
  [ -d "$OUT" ] || { echo "bench-scale.sh: no results at $OUT" >&2; exit 1; }
  python3 "$ROOT/scripts/scale-project.py" "$OUT" || exit 1
  exit 0
fi

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "=== bench-scale: build (release, offline, locked)" >&2
  cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >&2 || exit 1
fi
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "bench-scale.sh: missing $BIN/$b" >&2; exit 1; }
done
command -v python3 >/dev/null || { echo "bench-scale.sh: python3 missing" >&2; exit 1; }
# verify-scale lives in guests/bench-bin (NOT guests/bin): the marith gate
# test runs every guests/bin ELF with a fixed input and requires it to halt
# in 16384 cycles; verify-scale is seed-dialed and must stay out of that set.
# Build it from guests/src/verify-scale with the scripts/check-fit/build-fresh-guests.sh
# rustc+normalize pattern if missing.
[ -f "$ROOT/guests/bench-bin/verify-scale.elf" ] || { echo "bench-scale.sh: missing guests/bench-bin/verify-scale.elf" >&2; exit 1; }
[ -f "$ROOT/guests/bin/sha256-merkle-path.elf" ] || { echo "bench-scale.sh: missing guests/bin/sha256-merkle-path.elf" >&2; exit 1; }

RTIME="python3 $ROOT/scripts/rtime.py --"
OUT="$ROOT/benches/$TAG"
mkdir -p "$OUT/logs"
WORK="$(mktemp -d /tmp/magnetar-scale.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT

GIT_REV="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_TAG="$(git -C "$ROOT" describe --tags --abbrev=0 2>/dev/null || echo untagged)"
HOST_KERNEL="$(uname -sr -m 2>/dev/null || echo unknown)"
CSV="$OUT/summary.csv"
STAGES="$OUT/stages.csv"
# append-safe: a re-run with the same --tag (e.g. adding a larger point after
# an extrapolation decision) extends the record instead of clobbering it.
[ -f "$CSV" ] || printf 'guest,point_log2_t,seed_a,cycles_flag,log2_t,retired,preprocess_ms,vk_bytes,prove_ms,prove_kcycles_per_s_padded,prove_kcycles_per_s_retired,proof_bytes,verify_ms_median,verify_ms_min,verify_ms_max,verify_peak_rss_kib,prove_peak_rss_kib,outcome\n' > "$CSV"
[ -f "$STAGES" ] || printf 'guest,point_log2_t,stage,seconds\n' > "$STAGES"

# seed word0 = a for retired ~ 31/32 * 2^k  (retired = 27 + 6a, calibrated)
seed_a() { python3 - "$1" <<'EOF'
import sys
k = int(sys.argv[1])
a = int((2**k * 31 // 32) - 27) // 6
print(a)
EOF
}
make_seed() { python3 - "$1" "$2" <<'EOF'
import struct, sys
open(sys.argv[2], "wb").write(struct.pack("<Q", int(sys.argv[1])) + b"\0" * 24)
EOF
}

# parse_stages LOG STAGES G K — MAGNETAR_TIMING marks to rows; same-named
# sub-marks (ram:*, seq:* appear once per memory argument) are summed.
parse_stages() { python3 - "$1" "$2" "$3" "$4" <<'PYEOF'
import re, sys
log, out, g, k = sys.argv[1:5]
marks = []
for line in open(log):
    m = re.match(r"\[c3-timing\]\s+(\S+)\s+(start|[\d.]+) s", line)
    if m:
        marks.append((m.group(1), m.group(2)))
rows = [0.0 if val == "start" else float(val) for _, val in marks]
with open(out, "a") as f:
    summed = {}
    for (label, _), secs in zip(marks, rows):
        summed[label] = summed.get(label, 0.0) + secs
    for label, secs in summed.items():
        if secs > 0:
            f.write(f"{g},{k},{label},{secs:.3f}\n")
PYEOF
}

run_point() { # guest point_log2_t seed_a cycles_flag
  local G="$1" K="$2" A="$3" FLAG="$4"
  local ELF
  case "$G" in
    verify-scale) ELF="$ROOT/guests/bench-bin/$G.elf" ;;
    *) ELF="$ROOT/guests/bin/$G.elf" ;;
  esac
  local LOG="$OUT/logs/$G.$K.log"
  local SEED="$WORK/seed.$G.$K"
  if [ "$A" = "0" ]; then head -c 32 /dev/zero > "$SEED"; else make_seed "$A" "$SEED"; fi
  # preprocess (once per guest, cached by name)
  if [ ! -f "$WORK/vk.$G.bin" ]; then
    local T0=$(date +%s%N)
    "$BIN/magnetar-preprocess" --program "$ELF" --vk "$WORK/vk.$G.bin" \
      >"$OUT/logs/$G.preprocess.log" 2>&1 || { echo "guest $G: preprocess FAILED" >&2; return 1; }
    local T1=$(date +%s%N)
    PP_MS=$(( (T1-T0)/1000000 ))
  else
    PP_MS=0
  fi
  # prove under timeout; keep stage marks + RSS whatever happens
  local RC=0
  timeout "$TIMEOUT_S" $RTIME env MAGNETAR_TIMING=1 MAGNETAR_RSS=1 \
    "$BIN/magnetar-prove" --program "$ELF" --input "$SEED" --cycles "$FLAG" \
    --proof "$WORK/proof.bin" --public "$WORK/public.json" >"$LOG" 2>&1 || RC=$?
  local PROVE_MS=0 RSS=0 OUTCOME=ok
  if grep -q '^ELAPSED_MS ' "$LOG"; then
    PROVE_MS="$(grep -oP '^ELAPSED_MS \K[0-9]+' "$LOG")"
    RSS="$(grep -oP '^MAX_RSS_KIB \K[0-9]+' "$LOG")"
  fi
  if [ "$RC" -ne 0 ]; then
    if [ "$RC" -eq 124 ]; then OUTCOME="timeout_${TIMEOUT_S}s";
    elif [ "$RC" -eq 137 ] || [ "$RC" -eq 247 ]; then OUTCOME="oom_kill_sigkill";
    else OUTCOME="prove_fail_rc${RC}"; fi
    # partial stage marks are still the record: parse them before writing the row
    parse_stages "$LOG" "$STAGES" "$G" "$K"
    printf '%s,%s,%s,%s,0,0,%s,%s,%s,0,0,0,0,0,0,0,%s,%s\n' \
      "$G" "$K" "$A" "$FLAG" "$PP_MS" "$(stat -c%s "$WORK/vk.$G.bin" 2>/dev/null || echo 0)" \
      "$PROVE_MS" "${RSS:-0}" "$OUTCOME" >> "$CSV"
    echo "guest $G point 2^$K: $OUTCOME after ${PROVE_MS}ms rss=${RSS}KiB (marks kept)" >&2
    return 0
  fi
  [ -f "$WORK/proof.bin" ] || { OUTCOME="no_proof"; }
  parse_stages "$LOG" "$STAGES" "$G" "$K"
  if [ "$OUTCOME" != "ok" ]; then
    printf '%s,%s,%s,%s,0,0,%s,%s,%s,0,0,0,0,0,0,0,%s,%s\n' \
      "$G" "$K" "$A" "$FLAG" "$PP_MS" "$(stat -c%s "$WORK/vk.$G.bin" 2>/dev/null || echo 0)" \
      "$PROVE_MS" "${RSS}" "$OUTCOME" >> "$CSV"
    return 0
  fi
  local PROOF_BYTES=$(stat -c%s "$WORK/proof.bin")
  read -r LOG2_T RETIRED <<EOF
$(python3 -c "
b=open('$WORK/proof.bin','rb').read()
assert b[:4]==b'MAGP', 'bad magic'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'))")
EOF
  # verify (must accept), then time VERIFIES runs (median) + one RSS reading
  local V_OK=1 VTIMES="" VRSS=0
  "$BIN/magnetar-verify" --vk "$WORK/vk.$G.bin" --cycles "$FLAG" \
    --proof "$WORK/proof.bin" --public "$WORK/public.json" >"$WORK/vf0.log" 2>&1 || V_OK=0
  if [ "$V_OK" -eq 1 ]; then
    for _ in $(seq 1 "$VERIFIES"); do
      local A0=$(date +%s%N)
      "$BIN/magnetar-verify" --vk "$WORK/vk.$G.bin" --cycles "$FLAG" \
        --proof "$WORK/proof.bin" --public "$WORK/public.json" >/dev/null 2>&1 || true
      local B0=$(date +%s%N)
      VTIMES="$VTIMES $(( (B0-A0)/1000000 ))"
    done
    $RTIME "$BIN/magnetar-verify" --vk "$WORK/vk.$G.bin" --cycles "$FLAG" \
      --proof "$WORK/proof.bin" --public "$WORK/public.json" >"$WORK/vfr.log" 2>&1 || true
    VRSS="$(grep -oP '^MAX_RSS_KIB \K[0-9]+' "$WORK/vfr.log" || echo 0)"
  fi
  python3 - "$CSV" "$G" "$K" "$A" "$FLAG" "$LOG2_T" "$RETIRED" "$PP_MS" \
    "$(stat -c%s "$WORK/vk.$G.bin")" "$PROVE_MS" "$PROOF_BYTES" "$VRSS" "$RSS" "$V_OK" $VTIMES <<'EOF'
import sys
csv,g,k,a,flag,log2t,ret,pp,vkb,pms,pb,vrss,rss,vok = sys.argv[1:15]
vt=[int(x) for x in sys.argv[17:]]
padded = (2**int(log2t))/(int(pms)/1000.0)/1000.0 if int(pms)>0 else 0.0
byret  = int(ret)/(int(pms)/1000.0)/1000.0 if int(pms)>0 and int(ret)>0 else 0.0
if vt:
    vt.sort(); med=vt[len(vt)//2] if len(vt)%2 else (vt[len(vt)//2-1]+vt[len(vt)//2])//2
else:
    med=0
out=",".join([g,k,a,flag,log2t,ret,pp,vkb,pms,f"{padded:.1f}",f"{byret:.1f}",str(pb),
              str(med),str(min(vt)) if vt else "0",str(max(vt)) if vt else "0",
              str(vrss),str(rss),"ok" if vok=="1" else "verify_reject"])
open(csv,"a").write(out+"\n")
EOF
  echo "guest $G point 2^$K: T=2^$LOG2_T retired=$RETIRED prove=${PROVE_MS}ms rss=${RSS}KiB proof=${PROOF_BYTES}B verified=${V_OK}" >&2
}

for K in $POINTS; do
  A=$(seed_a "$K")
  run_point verify-scale "$K" "$A" "$((1 << K))"
done
if [ "$MERKLE" -eq 1 ]; then
  run_point sha256-merkle-path 15 0 4096   # natural size: floor doubles to T=2^15
fi

python3 "$ROOT/scripts/scale-project.py" "$OUT" || true
echo "=== bench-scale: wrote $OUT"
