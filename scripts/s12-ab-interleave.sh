#!/usr/bin/env bash
# s12-ab-interleave.sh — THE decisive salvage A/B instrument.
#
# Why: split per-side walls jobs land in different contention regimes
# (gate 1793050453 base e16: 346.8 s wall / 300.3 CPU-s at PSI~52 spin-
# inflated; gate 1793051973 head e16: 63.5 s wall / 91.9 CPU-s quiet) —
# cross-job stage walls are NOT comparable. This script runs BASE and
# HEAD proves BACK-TO-BACK in ONE job, alternating base,head x N, so any
# drift affects both sides equally; verdicts ride on per-side MEDIANS.
#
# Gates (all hard-asserted, MEASUREMENT-VALIDITY RULE):
#   base+head builds RC=0 (600s caps); every prove RUSAGE_EXIT 0;
#   proof sha IDENTICAL base-vs-head per scale on EVERY round (byte
#   identity re-proven per run); nonempty parsed table; retention-
#   checked worktree cleanup.
# Env: BASE_SHA (default 22e2b5b), POINTS (default 16), N (default 3),
#      QUIET_MAX_S (default 60, passed through to the harness).
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "S12AB-FAIL: no root" >&2; exit 1; }
BASE_SHA="${BASE_SHA:-22e2b5b}"
POINTS="${POINTS:-16}"
N="${N:-3}"
QMAX="${QUIET_MAX_S:-60}"
WT=/tmp/w1-base-wt
TSV=/tmp/s12-ab.tsv
die() { echo "S12AB-FAIL: $*" >&2; exit 1; }
ok()  { echo "S12AB-OK $*"; }

cleanup_worktree() {
  local W="$1"
  if [ -e "$W" ]; then
    local BYTES; BYTES="$(du -sb "$W" 2>/dev/null | cut -f1)"
    rm -rf "$W/target" || die "cleanup $W: rm target rc=$?"
    if git worktree remove --force "$W" >/dev/null 2>&1; then
      echo "S12AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN} mode=git-worktree"
    else
      git worktree prune >/dev/null 2>&1 || true
      rm -rf "$W" || die "cleanup $W: rm rc=$?"
      echo "S12AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN} mode=rm+prune"
    fi
    [ ! -e "$W" ] || die "cleanup $W: path still present"
  else
    echo "S12AB-CLEANUP_OK $W already-absent removed_bytes=0"
  fi
}

psi_now() { awk '/^some avg10/{ if (match($0, /avg10=[0-9.]+/)) { print substr($0, RSTART+7, RLENGTH-7); exit } }' /proc/pressure/cpu 2>/dev/null || echo "?"; }

stage_of() { # <log...> <stage-name> -> seconds (first match across given logs)
  local s="${@: -1}"; local logs=("${@:1:$#-1}")
  awk -v s="$s" '$0 ~ "^\\[c3-timing\\] +"s" " {for(i=1;i<=NF;i++) if($i+0==$i && $i ~ /[0-9]/) {print $i+0; exit}}' "${logs[@]}" 2>/dev/null | head -1
}
rusage_of() { # <log> <key> -> value
  awk -v k="$2" '$1=="RUSAGE_"k {print $2; exit}' "$1"
}
sha_of() { sha256sum "$1" 2>/dev/null | cut -c1-64; }

echo "==S12AB[1/4] builds (BASE $BASE_SHA / HEAD $(git rev-parse --short HEAD))"
cleanup_worktree "$WT"
git worktree add --detach "$WT" "$BASE_SHA" >/dev/null 2>&1 || die "worktree add"
( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" \
    && timeout 600 cargo build --release --offline --locked >"$WT/build.log" 2>&1 ) \
  || { tail -8 "$WT/build.log" 2>/dev/null; cleanup_worktree "$WT"; die "base build (600s cap)"; }
cp scripts/sumcheck-baseline.sh "$WT/scripts/" || die "copy harness to base"
ok "base build"
export CARGO_TARGET_DIR="$PWD/target"
timeout 600 cargo build --release --offline --locked >/tmp/s12ab-hb.log 2>&1 \
  || { tail -5 /tmp/s12ab-hb.log; die "head build (600s cap)"; }
ok "head build"

echo "==S12AB[2/4] interleaved proves: base,head x$N at points=[$POINTS] (quiet cap ${QMAX}s)"
: > "$TSV"
printf "side\tpoint\trun\tpsi_pre\tpsi_post\twall_ms\tcpu_s\tpcs_batch_s\tvs_outer_s\tprove_vs_s\tproof_sha\n" >> "$TSV"
declare -A FIRST_SHA
for i in $(seq 1 "$N"); do
  for SIDE in base head; do
    for K in $POINTS; do
      if [ "$SIDE" = base ]; then ROOTD="$WT"; BIN_SIDE="$WT/target/release"; else ROOTD="$PWD"; BIN_SIDE="$PWD/target/release"; fi
      TAG="s12ab-$SIDE"
      RD="$ROOTD/benches/prove-rate/attack-sumcheck/$TAG/run/fibonacci-scale.e$K"
      PLOG="/tmp/s12ab-${SIDE}-e${K}-r${i}.log"
      PRE="$(psi_now)"
      ( cd "$ROOTD" && CARGO_TARGET_DIR="$ROOTD/target" QUIET_MAX_S="$QMAX" \
          bash scripts/sumcheck-baseline.sh --points "$K" --tag "$TAG" > "$PLOG" 2>&1 )
      RC=$?
      POST="$(psi_now)"
      [ $RC -eq 0 ] || { tail -15 "$PLOG"; die "prove $SIDE e$K r$i rc=$RC"; }
      EX=$(grep -c '^RUSAGE_EXIT 0' "$PLOG"); [ "$EX" -eq 1 ] || die "prove $SIDE e$K r$i: RUSAGE_EXIT $EX"
      SHA="$(sha_of "$RD/proof.bin")"
      [ -n "$SHA" ] || die "proof sha empty $SIDE e$K r$i"
      KEY="e$K"; CUR="${FIRST_SHA[$KEY]:-}"
      if [ -z "$CUR" ]; then FIRST_SHA[$KEY]="$SHA"
      elif [ "$CUR" != "$SHA" ]; then die "byteid $SIDE e$K r$i: sha $SHA != first $CUR"; fi
      WALL=$(rusage_of "$PLOG" WALL_MS); CPU=$(rusage_of "$PLOG" CPU_S)
      DLOG="$ROOTD/benches/prove-rate/attack-sumcheck/$TAG/logs/fibonacci-scale.e$K.distilled.log"
      RLOG="$ROOTD/benches/prove-rate/attack-sumcheck/$TAG/logs/fibonacci-scale.e$K.prove.log"
      PB=$(stage_of "$PLOG" "$DLOG" "$RLOG" "pcs:batch")
      VO=$(stage_of "$PLOG" "$DLOG" "$RLOG" "vs:outer")
      PV=$(stage_of "$PLOG" "$DLOG" "$RLOG" "prove_vs")
      echo "run $SIDE e$K r$i: psi $PRE->$POST wall ${WALL}ms cpu ${CPU}s batch ${PB}s vsouter ${VO}s"
      grep -hE "^\[c3-timing\] +(pcs:batch|vs:outer|prove_vs)" "$PLOG" "$DLOG" "$RLOG" 2>/dev/null | head -3 | sed 's/^/    RAW /'
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$SIDE" "$K" "$i" "$PRE" "$POST" "$WALL" "$CPU" "$PB" "$VO" "$PV" "$SHA" >> "$TSV"
    done
  done
done

echo "==S12AB[3/4] verdict table (medians per side per scale)"
python3 - "$TSV" <<'EOF'
import sys, statistics
rows=[l.rstrip('\n').split('\t') for l in open(sys.argv[1]) if l.strip()]
hdr=rows[0]; rows=rows[1:]
data={}
for r in rows:
    side,point,run=r[0],r[1],r[2]
    d=dict(zip(hdr[3:],r[3:]))
    data.setdefault((side,point),[]).append(d)
print(f"{'side':6} {'pt':3} {'n':2} {'wall_ms':>9} {'cpu_s':>8} {'pcs:batch':>10} {'vs:outer':>9} {'prove_vs':>9}  psi(pre/post)")
def med(ds,k):
    vs=[float(d[k]) for d in ds if d.get(k) not in ('','?',None)]
    return statistics.median(vs) if vs else None
def fmt(v): return f"{v:.1f}" if v is not None else "-"
for (side,point),ds in sorted(data.items(), key=lambda x:(x[0][1],x[0][0])):
    psi=";".join(f"{d['psi_pre']}->{d['psi_post']}" for d in ds)
    print(f"{side:6} {point:3} {len(ds):2} {fmt(med(ds,'wall_ms')):>9} {fmt(med(ds,'cpu_s')):>8} {fmt(med(ds,'pcs_batch_s')):>10} {fmt(med(ds,'vs_outer_s')):>9} {fmt(med(ds,'prove_vs_s')):>9}  {psi}")
print()
for point in sorted({p for (_,p) in data}):
    b=data.get(('base',point),[]); h=data.get(('head',point),[])
    if not b or not h: continue
    for k,label in [('pcs_batch_s','pcs:batch'),('vs_outer_s','vs:outer'),('prove_vs_s','prove_vs'),('cpu_s','whole-prove cpu')]:
        bm=med(b,k); hm=med(h,k)
        if bm is not None and hm is not None:
            r=bm/hm
            print(f"e{point} {label}: base {bm:.3f} s vs head {hm:.3f} s -> head {r:.3f}x ({'FASTER' if r>1.001 else 'slower' if r<0.999 else 'flat'})")
shas={}
for r in rows:
    shas.setdefault(r[1],set()).add(r[10])
for p,s in shas.items():
    print(f"byteid e{p}: {'IDENTICAL' if len(s)==1 else 'DIFFERS!!'} ({len(s)} distinct shas)")
    if len(s)!=1: sys.exit(3)
EOF
[ $? -eq 0 ] || die "verdict table/python"

echo "==S12AB[4/4] cleanup"
cleanup_worktree "$WT"
echo "--- full TSV:"
cat "$TSV"
ok "interleaved A/B complete (N=$N, points=[$POINTS])"
echo "S12AB-PASS"
