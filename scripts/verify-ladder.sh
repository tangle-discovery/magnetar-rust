#!/usr/bin/env bash
# verify-ladder.sh — the exact-build verify ladder with rejection probes
# (owner: V1, verify-growth team, run 20261102a; the earlier beelink-gate
# harness of the verify-scale lead is extended, not replaced).
#
# One command runs, per shape and rung (--points, log2 of the --cycles
# request): preprocess; ONE prove at a time under MAGNETAR_TIMING=1 and
# scripts/peak_rss.py (wall, CPU, peak RSS); the first COLD process verify
# timed on its own; WARM process verifies (median); one in-process repeat
# (MAGNETAR_VERIFY_REPEAT) that separates process start-up from compute;
# one MAGNETAR_TIMING=1 verify (two in-process runs: cold marks, then warm
# marks) for the per-stage v_* and mpcs attribution; and, with --probes,
# the rejection probes at EVERY rung, each of which must exit nonzero:
#   flip-header   proof byte 8 (the log2 T field) flipped
#   flip-middle   proof byte n/2 flipped
#   flip-tail     proof byte n-1 flipped
#   changed-output  bit 0 of the first public output byte flipped
#   cross-key-<shape>  the proof against the OTHER shape's key (same rung)
#   cross-key-fibonacci  the proof against guests/fibonacci.elf's key
#   changed-request-plus1  --cycles N+1
#   changed-request-double --cycles 2N
# The verifier's stderr REJECT line (the stage that caught it) is recorded.
#
# Output: one machine-readable `LADDER ...` line per rung and, per shape,
# `growth_e<min>_to_e<max>=` (verify) and `proof_growth_e<a>_to_e<b>=`
# (the two smallest rungs). Artifacts under benches/verify-scale/<shape>/
# e<k>/ (logs, vk.bin, public.json, seed.bin, proof.sha256; proof.bin kept
# only under 1 MiB, else moved to $LADDER_BIG_PROOFS), plus ladder.csv,
# attribution.csv, probes.csv, HOST.txt and MANIFEST.sha256 in the out dir.
#
# Usage:
#   scripts/verify-ladder.sh [--shapes "fibonacci-scale branchy-scale"]
#       [--points "12 14 16 18 20"] [--probes] [--warm 3] [--repeat 5]
#       [--seed HEX64] [--reuse] [--no-build] [--out DIR] [--tar] [points...]
# Legacy: bare numeric arguments are points (default shape fibonacci-scale).
set -u
set -o pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
SHAPES="fibonacci-scale"
POINTS="12 14 16 18 20"
PROBES=0
WARM=3
REPEAT=5
SEED_HEX=""
REUSE=0
BUILD=1
TAR=0
OUT="$ROOT/benches/verify-scale"
BIG="${LADDER_BIG_PROOFS:-${CARGO_TARGET_DIR:-$ROOT/target}/verify-ladder-proofs}"
MIB=1048576
LEGACY_POINTS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --shapes) SHAPES="$2"; shift 2 ;;
    --points) POINTS="$2"; shift 2 ;;
    --probes) PROBES=1; shift ;;
    --warm) WARM="$2"; shift 2 ;;
    --repeat) REPEAT="$2"; shift 2 ;;
    --seed) SEED_HEX="$2"; shift 2 ;;
    --reuse) REUSE=1; shift ;;
    --no-build) BUILD=0; shift ;;
    --tar) TAR=1; shift ;;
    --out) OUT="$2"; shift 2 ;;
    [0-9]*) LEGACY_POINTS="$LEGACY_POINTS $1"; shift ;;
    *) echo "verify-ladder: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$LEGACY_POINTS" ] && POINTS="${LEGACY_POINTS# }"
mkdir -p "$OUT"
FAIL=0
fail_rung() { echo "verify-ladder: $1" >&2; FAIL=1; }

median() { # numbers on stdin -> median (lower-middle for even counts)
  sort -g | awk '{a[NR]=$1} END { if (NR == 0) { print "nan" } else { print a[int((NR + 1) / 2)] } }'
}
wall_us() { grep -oP '^WALL_US \K[0-9]+' "$1" | tail -1 || echo 0; }
us_to_ms() { python3 -c "print(f'{$1/1000:.2f}')"; }
cpu_ms() { grep -oP '^CPU_MS \K[0-9]+' "$1" | tail -1 || echo 0; }
inproc_ms() { # [verify-warm] run i/n X ms ACCEPT -> X of the given run
  grep -oP "\[verify-warm\] run $2/[0-9]+ \K[0-9.]+" "$1" | head -1 || echo nan
}
psi_now() { # host-wide CPU pressure, this cgroup's own pressure, 1-min load: the host is shared
  local h c l
  h="$(awk '/^some avg10/{sub("avg10=","",$2); print $2}' /proc/pressure/cpu 2>/dev/null || echo "?")"
  c="$(awk '/^some avg10/{sub("avg10=","",$2); print $2}' /sys/fs/cgroup/cpu.pressure 2>/dev/null || echo "?")"
  l="$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo "?")"
  echo "host=$h/cgroup=$c/load1=$l"
}
ratio() { python3 -c "a=float('$1'); b=float('$2'); print(f'{b/a:.2f}x' if a > 0 else 'nan')"; }

if [ "$BUILD" = 1 ]; then
  echo "=== verify-ladder: build (release, offline, locked)"
  cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || exit 1
fi
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b" >&2; exit 1; }
done
COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "commit=$COMMIT"
  echo "dirty=$(git -C "$ROOT" status --porcelain 2>/dev/null | grep -c . || echo 0)"
  for b in magnetar-preprocess magnetar-prove magnetar-verify; do
    echo "sha256_$b=$(sha256sum "$BIN/$b" | cut -d' ' -f1)"
  done
  echo "cpu_model=$(lscpu | awk -F: '/Model name/{sub(/^ +/,"",$2); print $2; exit}')"
  echo "nproc=$(nproc)"
  echo "cgroup_cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null | tr ' ' '/')"
  echo "cgroup_memory_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)"
  echo "rustc=$(rustc --version)"
  echo "kernel=$(uname -r)"
  for f in pclmulqdq vpclmulqdq avx2 avx512f gfni sha_ni; do
    grep -qm1 " $f" /proc/cpuinfo && echo "cpuflag_$f=yes" || echo "cpuflag_$f=no"
  done
} > "$OUT/HOST.txt"
cat "$OUT/HOST.txt"

echo "=== verify-ladder: scale guests for shapes [$SHAPES] points [$POINTS]"
for S in $SHAPES; do
  MISSING=""
  for K in $POINTS; do
    [ -f "$ROOT/guests/scale/bin/$S.e$K.elf" ] || MISSING="yes"
  done
  if [ -n "$MISSING" ]; then
    "$ROOT/guests/scale/build.sh" --points "$POINTS" --shapes "$S" >&2 || exit 1
  fi
done

if [ -z "$SEED_HEX" ]; then
  if [ "$REUSE" = 1 ] && [ -f "$OUT/seed.txt" ]; then
    SEED_HEX="$(sed 's/^seed_hex=//' "$OUT/seed.txt")"
  else
    SEED_HEX="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  fi
fi
echo "=== verify-ladder: input seed $SEED_HEX"
echo "seed_hex=$SEED_HEX" > "$OUT/seed.txt"

# The manifest fibonacci key for the cross-program probe (preprocess reads
# only the program; this key is the one the check would hold for fibonacci).
FIBVK="$OUT/fibonacci-manifest.vk"
"$BIN/magnetar-preprocess" --program "$ROOT/guests/fibonacci.elf" --vk "$FIBVK" > "$OUT/fibonacci-manifest.preprocess.log" 2>&1 \
  || { echo "preprocess guests/fibonacci.elf FAILED" >&2; exit 2; }

CSV="$OUT/ladder.csv"
printf 'shape,point,log2T,retired,proof_bytes,prove_wall_s,prove_cpu_s,prove_peak_rss_gib,verify_cold_ms,verify_cold_inproc_ms,verify_cold_cpu_ms,verify_warm_med_ms,verify_warm_runs_ms,verify_warm_inproc_med_ms,verify_repeat_run1_ms,verify_repeat_med_ms,verify_repeat_runs_ms,honest,probes_rejected,probes_total,psi_some_avg10,vk_sha256,proof_sha256\n' > "$CSV"
ATTR="$OUT/attribution.csv"
printf 'shape,point,run,order,mark,ms\n' > "$ATTR"
PROBECSV="$OUT/probes.csv"
printf 'shape,point,probe,exit,stderr\n' > "$PROBECSV"

run_verify() { # jail cycles log [ENV=VAL ...] -> rc; uses the jail's vk/proof/public
  local jail="$1" cyc="$2" log="$3"; shift 3
  ( cd "$jail" && env "$@" python3 "$ROOT/scripts/peak_rss.py" "$BIN/magnetar-verify" \
      --vk vk.bin --cycles "$cyc" --proof proof.bin --public public.json ) > "$log" 2>&1
}

declare -A COLD_MS WARM_MS INPROC_MS BYTES
for S in $SHAPES; do
  for K in $POINTS; do
    D="$OUT/$S/e$K"
    mkdir -p "$D"
    N=$((1 << K))
    ELF="$ROOT/guests/scale/bin/$S.e$K.elf"
    python3 - "$SEED_HEX" "$D/seed.bin" <<'EOF'
import sys
open(sys.argv[2], "wb").write(bytes.fromhex(sys.argv[1]))
EOF
    echo "=== $S e$K: preprocess"
    "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" > "$D/preprocess.log" 2>&1 \
      || { fail_rung "$S e$K preprocess FAILED"; continue; }
    PROOF="$D/proof.bin"
    [ -f "$PROOF" ] || { [ -f "$BIG/$S/e$K/proof.bin" ] && PROOF="$BIG/$S/e$K/proof.bin"; }
    if [ "$REUSE" = 1 ] && [ -f "$PROOF" ] && [ -f "$D/public.json" ] && [ -f "$D/prove.log" ]; then
      echo "=== $S e$K: reusing $PROOF"
    else
      PROOF="$D/proof.bin"
      echo "=== $S e$K: prove --cycles $N (MAGNETAR_TIMING=1; psi avg10 $(psi_now))"
      MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
        "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" \
        --cycles "$N" --proof "$PROOF" --public "$D/public.json" \
        > "$D/prove.log" 2>&1 || { fail_rung "$S e$K prove FAILED rc=$?"; continue; }
    fi
    read -r LOG2T RET PB <<EOF
$(python3 -c "
b=open('$PROOF','rb').read()
assert b[:4]==b'MAGP'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'), len(b))")
EOF
    PW="$(grep -oP '^WALL_MS \K[0-9]+' "$D/prove.log" | tail -1 || echo 0)"
    PR="$(grep -oP '^PEAK_RSS_BYTES \K[0-9]+' "$D/prove.log" | tail -1 || echo 0)"
    PC="$(cpu_ms "$D/prove.log")"
    PROOF_SHA="$(sha256sum "$PROOF" | cut -d' ' -f1)"
    echo "$PROOF_SHA  proof.bin  bytes=$PB" > "$D/proof.sha256"
    VK_SHA="$(sha256sum "$D/vk.bin" | cut -d' ' -f1)"
    JAIL="$D/jail"
    rm -rf "$JAIL"; mkdir -p "$JAIL"
    cp "$D/vk.bin" "$JAIL/vk.bin"; cp "$PROOF" "$JAIL/proof.bin"; cp "$D/public.json" "$JAIL/public.json"

    echo "=== $S e$K: cold verify (psi avg10 $(psi_now))"
    PSI="$(psi_now)"
    HONEST=ACCEPT
    run_verify "$JAIL" "$N" "$D/verify-cold.log" || { HONEST=REJECT; fail_rung "$S e$K honest verify REJECTED: $(grep -m1 REJECT "$D/verify-cold.log")"; }
    COLD="$(us_to_ms "$(wall_us "$D/verify-cold.log")")"
    COLD_IN="$(inproc_ms "$D/verify-cold.log" 1)"
    COLD_CPU="$(cpu_ms "$D/verify-cold.log")"

    echo "=== $S e$K: warm verify x$WARM"
    WRUNS=(); WIN=()
    for i in $(seq 1 "$WARM"); do
      run_verify "$JAIL" "$N" "$D/verify-warm-$i.log" || { HONEST=REJECT; fail_rung "$S e$K warm verify $i REJECTED"; }
      WRUNS+=("$(us_to_ms "$(wall_us "$D/verify-warm-$i.log")")")
      WIN+=("$(inproc_ms "$D/verify-warm-$i.log" 1)")
    done
    WMED="$(printf '%s\n' "${WRUNS[@]}" | median)"
    WINMED="$(printf '%s\n' "${WIN[@]}" | median)"

    echo "=== $S e$K: in-process repeat x$REPEAT"
    run_verify "$JAIL" "$N" "$D/verify-repeat.log" MAGNETAR_VERIFY_REPEAT="$REPEAT" || { HONEST=REJECT; fail_rung "$S e$K repeat verify REJECTED"; }
    RRUNS="$(grep -oP '\[verify-warm\] run [0-9]+/[0-9]+ \K[0-9.]+' "$D/verify-repeat.log" | tr '\n' ' ')"
    R1="$(inproc_ms "$D/verify-repeat.log" 1)"
    RMED="$(grep -oP '\[verify-warm\] run [0-9]+/[0-9]+ \K[0-9.]+' "$D/verify-repeat.log" | tail -n +2 | median)"

    echo "=== $S e$K: timing verify (MAGNETAR_TIMING=1, two in-process runs)"
    run_verify "$JAIL" "$N" "$D/verify-timing.log" MAGNETAR_TIMING=1 MAGNETAR_VERIFY_REPEAT=2 || { HONEST=REJECT; fail_rung "$S e$K timing verify REJECTED"; }
    python3 - "$D/verify-timing.log" "$S" "$K" >> "$ATTR" <<'EOF'
import re, sys
log, shape, k = sys.argv[1], sys.argv[2], sys.argv[3]
run, order = 1, 0
mark_re = re.compile(r"^\[(c3|mpcs)-timing\]\s+(.*?)\s+(start|[0-9.]+ s)\s*$")
for line in open(log, errors="replace"):
    m = re.match(r"\[verify-warm\] run (\d+)/(\d+) ([0-9.]+) ms", line)
    if m:
        print(f"{shape},{k},{run},{order},total_inproc,{float(m.group(3)):.3f}")
        run += 1; order = 0
        continue
    m = mark_re.match(line.rstrip())
    if not m:
        continue
    label = m.group(2).strip().replace(",", ";")
    val = m.group(3)
    ms = "start" if val == "start" else f"{float(val.split()[0]) * 1000:.3f}"
    print(f"{shape},{k},{run},{order},{label},{ms}")
    order += 1
EOF

    PROBES_REJ=0; PROBES_TOT=0
    if [ "$PROBES" = 1 ]; then
      echo "=== $S e$K: rejection probes"
      : > "$D/probes.log"
      probe() { # name cycles vk proof public
        local name="$1" cyc="$2" vk="$3" pf="$4" pub="$5" rc line
        PROBES_TOT=$((PROBES_TOT + 1))
        ( cd "$JAIL" && "$BIN/magnetar-verify" --vk "$vk" --cycles "$cyc" --proof "$pf" --public "$pub" ) > "$JAIL/probe.out" 2>&1
        rc=$?
        line="$(grep -m1 -E '^magnetar-verify: REJECT' "$JAIL/probe.out" | sed 's/,/;/g')"
        [ -z "$line" ] && line="$(grep -v '^\[verify-warm\]' "$JAIL/probe.out" | grep -m1 -E 'REJECT|error|panick' | sed 's/,/;/g')"
        [ -z "$line" ] && line="$(grep -v '^\[verify-warm\]' "$JAIL/probe.out" | grep -m1 . | sed 's/,/;/g')"
        if [ "$rc" != 0 ]; then
          PROBES_REJ=$((PROBES_REJ + 1)); echo "PROBE $name exit=$rc REJECT: $line" >> "$D/probes.log"
        else
          echo "PROBE $name exit=0 ACCEPTED (FAILURE)" >> "$D/probes.log"; fail_rung "$S e$K probe $name ACCEPTED"
        fi
        echo "$S,$K,$name,$rc,\"$line\"" >> "$PROBECSV"
      }
      python3 - "$JAIL" <<'EOF'
import json, sys
j = sys.argv[1]
b = open(f"{j}/proof.bin", "rb").read()
n = len(b)
for name, pos in (("header", 8), ("middle", n // 2), ("tail", n - 1)):
    bad = bytearray(b); bad[pos] ^= 1
    open(f"{j}/flip-{name}.bin", "wb").write(bad)
pub = json.load(open(f"{j}/public.json"))
out = bytearray(bytes.fromhex(pub["output"]))
out[0] ^= 1
json.dump(dict(pub, output=out.hex()), open(f"{j}/bad-output.json", "w"))
EOF
      probe flip-header "$N" vk.bin flip-header.bin public.json
      probe flip-middle "$N" vk.bin flip-middle.bin public.json
      probe flip-tail "$N" vk.bin flip-tail.bin public.json
      probe changed-output "$N" vk.bin proof.bin bad-output.json
      for O in $SHAPES; do
        [ "$O" = "$S" ] && continue
        OELF="$ROOT/guests/scale/bin/$O.e$K.elf"
        [ -f "$OELF" ] || continue
        "$BIN/magnetar-preprocess" --program "$OELF" --vk "$JAIL/other-$O.vk" > /dev/null 2>&1 || continue
        probe "cross-key-$O" "$N" "other-$O.vk" proof.bin public.json
      done
      cp "$FIBVK" "$JAIL/fibonacci.vk"
      probe cross-key-fibonacci "$N" fibonacci.vk proof.bin public.json
      probe changed-request-plus1 "$((N + 1))" vk.bin proof.bin public.json
      probe changed-request-double "$((2 * N))" vk.bin proof.bin public.json
      cat "$D/probes.log"
    fi
    rm -rf "$JAIL"
    if [ "$PB" -ge "$MIB" ] && [ "$PROOF" = "$D/proof.bin" ]; then
      mkdir -p "$BIG/$S/e$K"; mv "$PROOF" "$BIG/$S/e$K/proof.bin"
      echo "proof.bin is $PB B (>= 1 MiB): kept at $BIG/$S/e$K/proof.bin, not committed" >> "$D/proof.sha256"
    fi
    PWS="$(python3 -c "print(f'{$PW/1000:.3f}')")"
    PCS="$(python3 -c "print(f'{$PC/1000:.3f}')")"
    PRG="$(python3 -c "print(f'{$PR/2**30:.3f}')")"
    LINE="LADDER shape=$S k=$K cycles=$N log2T=$LOG2T retired=$RET proof_bytes=$PB prove_wall_s=$PWS prove_cpu_s=$PCS prove_peak_rss_gib=$PRG verify_cold_ms=$COLD verify_cold_inproc_ms=$COLD_IN verify_cold_cpu_ms=$COLD_CPU verify_warm_med${WARM}_ms=$WMED verify_warm_inproc_med_ms=$WINMED verify_repeat_run1_ms=$R1 verify_repeat_med_ms=$RMED honest=$HONEST probes=$PROBES_REJ/$PROBES_TOT psi_some_avg10=$PSI"
    echo "$LINE" | tee "$D/summary.txt"
    echo "$S,$K,$LOG2T,$RET,$PB,$PWS,$PCS,$PRG,$COLD,$COLD_IN,$COLD_CPU,$WMED,\"$(printf '%s ' "${WRUNS[@]}")\",$WINMED,$R1,$RMED,\"$RRUNS\",$HONEST,$PROBES_REJ,$PROBES_TOT,$PSI,$VK_SHA,$PROOF_SHA" >> "$CSV"
    COLD_MS["$S/$K"]="$COLD"; WARM_MS["$S/$K"]="$WMED"; INPROC_MS["$S/$K"]="$RMED"; BYTES["$S/$K"]="$PB"
  done
done

echo "=== verify-ladder: growth"
SORTED="$(printf '%s\n' $POINTS | sort -n | tr '\n' ' ')"
KMIN="${SORTED%% *}"; KMAX="${SORTED##* }"; KMAX="${KMAX% }"
set -- $SORTED; K2="${2:-}"
for S in $SHAPES; do
  if [ -n "${COLD_MS[$S/$KMIN]:-}" ] && [ -n "${COLD_MS[$S/$KMAX]:-}" ]; then
    echo "growth_e${KMIN}_to_e${KMAX}=$(ratio "${COLD_MS[$S/$KMIN]}" "${COLD_MS[$S/$KMAX]}") shape=$S cold_ms=${COLD_MS[$S/$KMIN]}->${COLD_MS[$S/$KMAX]} warm_med_ms=${WARM_MS[$S/$KMIN]}->${WARM_MS[$S/$KMAX]} warm_growth=$(ratio "${WARM_MS[$S/$KMIN]}" "${WARM_MS[$S/$KMAX]}") inproc_med_ms=${INPROC_MS[$S/$KMIN]}->${INPROC_MS[$S/$KMAX]} inproc_growth=$(ratio "${INPROC_MS[$S/$KMIN]}" "${INPROC_MS[$S/$KMAX]}") bar=8x" | tee "$OUT/$S/growth.txt"
  fi
  if [ -n "$K2" ] && [ -n "${BYTES[$S/$KMIN]:-}" ] && [ -n "${BYTES[$S/$K2]:-}" ]; then
    echo "proof_growth_e${KMIN}_to_e${K2}=$(ratio "${BYTES[$S/$KMIN]}" "${BYTES[$S/$K2]}") shape=$S bytes=${BYTES[$S/$KMIN]}->${BYTES[$S/$K2]} bar=2x" | tee -a "$OUT/$S/growth.txt"
  fi
done

echo "=== verify-ladder: manifest"
( cd "$ROOT" && find "${OUT#$ROOT/}" -type f -not -name ANALYSIS.md -not -name MANIFEST.sha256 | sort | xargs sha256sum ) > "$OUT/MANIFEST.sha256" 2>/dev/null || true
cat "$CSV"
if [ "$TAR" = 1 ]; then
  echo "=== verify-ladder: emitting artifacts (base64 tar, stdout)"
  ( cd "$ROOT" && tar czf - "${OUT#$ROOT/}" ) | base64 -w 0
  echo
fi
if [ "$FAIL" = 0 ]; then
  echo "=== verify-ladder: done (every rung accepted; every probe rejected)"
else
  echo "=== verify-ladder: done WITH FAILURES (see stderr)"
fi
exit "$FAIL"
