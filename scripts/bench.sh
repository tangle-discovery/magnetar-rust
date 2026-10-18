#!/usr/bin/env bash
# bench.sh — Magnetar per-workload metrics harness (owner: core lead).
#
# Measures, per Table-1 workload guest, per cycle count:
#   preprocess time + vk size, prove wall time, peak RSS (/usr/bin/time -v),
#   retired cycles (parsed from the proof header), proof size,
#   verify wall time (median of VERIFIES runs), proving rate.
# Emits benches/<tag>/summary.csv + summary.json + table.md + raw logs.
# Rows are only recorded for artifacts that VERIFY (never ship an unverified
# metric). Re-run per release candidate with a fresh --tag.
#
# Usage: scripts/bench.sh [--tag NAME] [--cycles "4096 1048576"] \
#                         [--guests "fibonacci sha256 ..."] [--repeats N]
# Env:   CARGO_TARGET_DIR (build dir, as everywhere), MAGNETAR_SKIP_BUILD=1
#        to reuse already-built binaries.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"

TAG="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-')-$(date -u +%Y%m%dT%H%M%SZ)"
CYCLES_LIST="4096 1048576"
GUESTS=""
VERIFIES=5
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --cycles) CYCLES_LIST="$2"; shift 2 ;;
    --guests) GUESTS="$2"; shift 2 ;;
    --repeats) VERIFIES="$2"; shift 2 ;;
    *) echo "bench.sh: unknown arg $1" >&2; exit 2 ;;
  esac
done

if [ -z "${MAGNETAR_SKIP_BUILD:-}" ]; then
  echo "=== bench: build (release, offline, locked)" >&2
  cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >&2 || exit 1
fi
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "bench.sh: missing $BIN/$b" >&2; exit 1; }
done
if command -v /usr/bin/time >/dev/null 2>&1; then
  RTIME="/usr/bin/time -v"; RTIME_KIND="gnu-time -v"
else
  # No GNU time on this host: getrusage(RUSAGE_CHILDREN) wrapper reports the
  # same quantities (wall ms + ru_maxrss KiB). See scripts/rtime.py.
  RTIME="python3 $ROOT/scripts/rtime.py --"; RTIME_KIND="rtime.py(getrusage)"
fi
command -v python3 >/dev/null || { echo "bench.sh: python3 missing" >&2; exit 1; }

# Guest list: from magnetar.json (canonical order), unless --guests.
if [ -z "$GUESTS" ]; then
  GUESTS="$(python3 -c '
import json
print(" ".join(json.load(open("'"$ROOT"'/magnetar.json"))["guests"].keys()))')"
fi

OUT="$ROOT/benches/$TAG"
mkdir -p "$OUT/logs"
WORK="$(mktemp -d /tmp/magnetar-bench.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT
SEED="$WORK/seed.bin"
# Fixed seed (selfcheck convention): comparable across runs and schemes.
head -c 32 /dev/zero > "$SEED"

GIT_REV="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
HOST_KERNEL="$(uname -sr -m 2>/dev/null || echo unknown)"
# Scheme: vk flags bit 0 (engine::Scheme::for_vk). Probed per guest below,
# but the active CLI scheme is constant within one build.
CSV="$OUT/summary.csv"
printf 'guest,cycles,log2_cycles,log2_proof_t,retired,preprocess_ms,vk_bytes,prove_ms,prove_kcycles_per_s_padded,prove_kcycles_per_s_retired,proof_bytes,verify_ms_median,verify_ms_min,verify_ms_max,peak_rss_kib,scheme,verified\n' > "$CSV"

for g in $GUESTS; do
  ELF="$(python3 -c '
import json
print(json.load(open("'"$ROOT"'/magnetar.json"))["guests"]["'"$g"'"])')"
  if [ ! -f "$ROOT/$ELF" ]; then
    echo "guest $g: MISSING ($ELF)" | tee -a "$OUT/logs/$g.log"
    printf '%s,0,0,0,0,0,0,0,0,0,0,0,0,0,0,missing,0\n' "$g" >> "$CSV"
    continue
  fi
  # ---- preprocess ----
  T0=$(date +%s%N)
  "$BIN/magnetar-preprocess" --program "$ROOT/$ELF" --vk "$WORK/vk.bin" \
    >"$OUT/logs/$g.preprocess.log" 2>&1 || { echo "guest $g: preprocess FAILED" | tee -a "$OUT/logs/$g.log"; continue; }
  T1=$(date +%s%N)
  PP_MS=$(( (T1-T0)/1000000 ))
  VK_BYTES=$(stat -c%s "$WORK/vk.bin")
  # vk layout (wire.rs): magic[0..4] ver[4..8] sec[8..10] flags[10] program[11..43]
  SCHEME="$(python3 -c "print('c3' if (open('$WORK/vk.bin','rb').read()[10]&1) else 'audit')")"

  for CYCLES in $CYCLES_LIST; do
    LOG="$OUT/logs/$g.$CYCLES.log"
    # If the guest cannot halt within CYCLES, walk up to the next power of
    # two (max 2^22) and record the substituted value.
    EFF=$CYCLES
    while [ "$EFF" -le 4194304 ]; do
      if $RTIME "$BIN/magnetar-prove" \
          --program "$ROOT/$ELF" --input "$SEED" --cycles "$EFF" \
          --proof "$WORK/proof.bin" --public "$WORK/public.json" \
          >"$LOG" 2>&1; then break; fi
      if grep -q "did not halt within" "$LOG"; then
        EFF=$((EFF*2))
      else
        echo "guest $g @$CYCLES: prove FAILED (see $LOG)" | tee -a "$OUT/logs/$g.log"
        EFF=0; break
      fi
    done
    if [ "$EFF" -eq 0 ]; then
      printf '%s,%s,%s,0,0,%s,%s,0,0,0,0,0,0,0,0,%s,0\n' \
        "$g" "$CYCLES" "$(python3 -c "print($CYCLES.bit_length()-1)")" "$PP_MS" "$VK_BYTES" "$SCHEME" >> "$CSV"
      continue
    fi
    [ "$EFF" -ne "$CYCLES" ] && echo "guest $g: requested $CYCLES, guest needs $EFF (substituted)" | tee -a "$OUT/logs/$g.log"
    # prove wall + RSS from the timer output (rtime.py or GNU time -v, in $LOG)
    if grep -q '^ELAPSED_MS ' "$LOG"; then
      PROVE_MS="$(grep -oP '^ELAPSED_MS \K[0-9]+' "$LOG")"
      RSS_KIB="$(grep -oP '^MAX_RSS_KIB \K[0-9]+' "$LOG")"
    else
      PROVE_MS="$(grep -oP 'Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): \K.*' "$LOG" | python3 -c '
import sys
s=sys.stdin.read().strip()
def to_ms(s):
    parts=s.replace("h",":").replace("m",":").replace("s","").split(":")
    if len(parts)==3: h,m,sec=parts
    elif len(parts)==2: m,sec=parts; h=0
    else: h=m=0; sec=parts[0]
    return int(((int(h)*60+int(m))*60+float(sec))*1000)
print(to_ms(s))')"
      RSS_KIB="$(grep -oP 'Maximum resident set size \(kbytes\): \K[0-9]+' "$LOG")"
    fi
    [ -n "${PROVE_MS:-}" ] || PROVE_MS=0
    [ -n "${RSS_KIB:-}" ] || RSS_KIB=0
    PROOF_BYTES=$(stat -c%s "$WORK/proof.bin")
    # Proof header: MAGP | u32 ver | u32 log2_T | u32 retired (LE).
    read -r LOG2_T RETIRED <<EOF
$(python3 -c "
b=open('$WORK/proof.bin','rb').read()
assert b[:4]==b'MAGP', 'bad magic'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'))")
EOF
    # verify (must accept); time VERIFIES runs, keep median
    V_OK=1
    if ! "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles "$EFF" \
        --proof "$WORK/proof.bin" --public "$WORK/public.json" \
        >"$WORK/vf.log" 2>&1; then V_OK=0; fi
    VTIMES=""
    if [ "$V_OK" -eq 1 ]; then
      for _ in $(seq 1 "$VERIFIES"); do
        A=$(date +%s%N)
        "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles "$EFF" \
          --proof "$WORK/proof.bin" --public "$WORK/public.json" >/dev/null 2>&1 || true
        B=$(date +%s%N)
        VTIMES="$VTIMES $(( (B-A)/1000000 ))"
      done
    fi
    STATS="$(python3 - "$EFF" "$RETIRED" "$PROVE_MS" $VTIMES <<'EOF'
import sys
cycles=int(sys.argv[1]); retired=int(sys.argv[2]); ms=int(sys.argv[3])
padded = cycles/(ms/1000.0)/1000.0 if ms>0 else 0.0
byret  = retired/(ms/1000.0)/1000.0 if ms>0 and retired>0 else 0.0
vt=[int(x) for x in sys.argv[4:]]
if vt:
    vt.sort(); med=vt[len(vt)//2] if len(vt)%2 else (vt[len(vt)//2-1]+vt[len(vt)//2])//2
    print(f"{padded:.1f},{byret:.1f},{med},{min(vt)},{max(vt)}")
else:
    print("0,0,0,0,0")
EOF
)"
    python3 - "$CSV" "$g" "$EFF" "$LOG2_T" "$RETIRED" "$PP_MS" "$VK_BYTES" "$PROVE_MS" "$STATS" "$PROOF_BYTES" "$RSS_KIB" "$SCHEME" "$V_OK" <<'EOF'
import sys
csv,g,eff,log2t,ret,pp,vkb,pms,stats,pb,rss,scheme,vok = sys.argv[1:]
padded,byret,med,vmin,vmax = stats.split(",")
row=",".join([g,eff,str(int(eff).bit_length()-1),log2t,ret,pp,vkb,pms,padded,byret,pb,med,vmin,vmax,rss,scheme,vok])
lines=open(csv).read().splitlines()
# replace the (possibly malformed) last line for this guest+cycles
for i in range(len(lines)-1,-1,-1):
    f=lines[i].split(",")
    if len(f)==17 and f[0]==g and f[1]==eff:
        lines[i]=row; break
else:
    lines.append(row)
open(csv,"w").write("\n".join(lines)+"\n")
EOF
    echo "guest $g @2^$(python3 -c "print((int('$EFF') & -int('$EFF')).bit_length()-1)"): prove ${PROVE_MS}ms log2_T=${LOG2_T} retired=${RETIRED} proof=${PROOF_BYTES}B rss=${RSS_KIB}KiB verify_med=$(echo "$STATS" | cut -d, -f3)ms ok=${V_OK}"
  done
done

python3 - "$CSV" "$OUT" "$GIT_REV" "$TAG" "$HOST_KERNEL" "$VERIFIES" "$CYCLES_LIST" <<'EOF'
import sys, json, csv, statistics
csvpath, out, rev, tag, kernel, verifies, cyc = sys.argv[1:]
rows=list(csv.DictReader(open(csvpath)))
cols=["guest","cycles","log2_cycles","log2_proof_t","retired","preprocess_ms","vk_bytes","prove_ms",
      "prove_kcycles_per_s_padded","prove_kcycles_per_s_retired","proof_bytes",
      "verify_ms_median","verify_ms_min","verify_ms_max","peak_rss_kib","scheme","verified"]
intc=["cycles","log2_cycles","log2_proof_t","retired","preprocess_ms","vk_bytes","prove_ms","proof_bytes",
      "verify_ms_median","verify_ms_min","verify_ms_max","peak_rss_kib"]
for r in rows:
    for c in intc:
        try: r[c]=int(r[c] or 0)
        except: r[c]=0
    for c in ["prove_kcycles_per_s_padded","prove_kcycles_per_s_retired"]:
        try: r[c]=float(r[c] or 0)
        except: r[c]=0.0
    r["verified"]=int(r["verified"] or 0)
json.dump({"tag":tag,"git_rev":rev,"host":kernel,"timer":__import__("os").environ.get("RTIME_KIND","?"),
           "verify_repeats":int(verifies),
           "cycles_list":[int(x) for x in cyc.split()],"rows":rows},
          open(out+"/summary.json","w"), indent=1)
# markdown table
md=["| guest | cycles (flag) | proof 2^T | retired | preprocess ms | vk B | prove ms | rate (kcy/s, padded) | rate (kcy/s, retired) | proof B | verify ms (med) | peak RSS MiB | scheme | ok |",
    "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
for r in rows:
    md.append("| {guest} | {cycles} | 2^{log2_proof_t} | {retired} | {preprocess_ms} | {vk_bytes} | {prove_ms} | {p:.1f} | {q:.1f} | {proof_bytes} | {verify_ms_median} | {rss:.1f} | {scheme} | {verified} |".format(
        rss=r["peak_rss_kib"]/1024.0, p=r["prove_kcycles_per_s_padded"], q=r["prove_kcycles_per_s_retired"], **{k:r[k] for k in r if k in cols}))
open(out+"/table.md","w").write("\n".join(md)+"\n")
ok=[r for r in rows if r["verified"]==1 and r["prove_ms"]>0]
if ok:
    big=max(r["cycles"] for r in ok)
    filled=[r for r in ok if r["cycles"]==big]
    print(f"verified rows: {len(ok)}/{len(rows)}; at flag {big}: "
          f"padded-rate range {min(r['prove_kcycles_per_s_padded'] for r in filled):.0f}-{max(r['prove_kcycles_per_s_padded'] for r in filled):.0f} kcy/s, "
          f"proof log2_t {min(r['log2_proof_t'] for r in ok)}-{max(r['log2_proof_t'] for r in ok)}, "
          f"max RSS {max(r['peak_rss_kib'] for r in ok)/1024:.1f} MiB, "
          f"max proof {max(r['proof_bytes'] for r in ok)} B, "
          f"max verify {max(r['verify_ms_median'] for r in ok)} ms")
EOF
echo "=== bench: wrote $OUT"
