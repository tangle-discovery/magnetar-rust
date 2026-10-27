#!/usr/bin/env bash
# kp-fournumbers.sh — paired base/head four-numbers rung for the
# kernel-parity battery: wall, cyc/s (cycles = 2^K padded), proof bytes,
# peak RSS, per-prove PSI; CPU-s columns are the decision unit (approaches
# page A/B rules). base=0c2e71d in an isolated worktree (per-side
# CARGO_TARGET_DIR; ENV-INHERITANCE TRAP honored), head=the current
# checkout. Asserts: builds RC=0, every prove RUSAGE_EXIT 0 + verify OK,
# proof sha IDENTICAL base-vs-head per scale.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "KP4N-FAIL: no root" >&2; exit 1; }
BASE_SHA="${KP4N_BASE:-0c2e71d}"
WT=/tmp/kp4n-base
die() { echo "KP4N-FAIL: $*" >&2; exit 1; }
ok() { echo "KP4N-OK $*"; }
psi_now() { awk '/^some avg10/{print $4}' /proc/pressure/cpu 2>/dev/null || echo "?"; }

cleanup_worktree() {
  local W="$1"
  if [ -e "$W" ]; then
    rm -rf "$W/target" || die "cleanup $W: rm target"
    if git worktree remove --force "$W" >/dev/null 2>&1; then
      echo "KP4N-CLEANUP_OK $W mode=git-worktree"
    else
      git worktree prune >/dev/null 2>&1 || true
      rm -rf "$W" || die "cleanup $W: rm"
      echo "KP4N-CLEANUP_OK $W mode=rm+prune"
    fi
    [ ! -e "$W" ] || die "cleanup $W: still present"
  fi
}

echo "==KP4N[1/3] builds (base $BASE_SHA / head $(git rev-parse --short HEAD))"
cleanup_worktree "$WT"
git worktree add --detach "$WT" "$BASE_SHA" >/dev/null 2>&1 || die "worktree add"
( cd "$WT" && CARGO_TARGET_DIR="$WT/target" timeout 700 cargo build --release --offline --locked >"$WT/build.log" 2>&1 ) \
  || { tail -8 "$WT/build.log" 2>/dev/null; cleanup_worktree "$WT"; die "base build"; }
ok "base build"
CARGO_TARGET_DIR="$PWD/target" timeout 700 cargo build --release --offline --locked >/tmp/kp4n-hb.log 2>&1 \
  || { tail -5 /tmp/kp4n-hb.log; die "head build"; }
ok "head build"

echo "==KP4N[2/3] paired proves: base,head x1 at e16,e18 (harness waits for quiet)"
declare -A SHA
for K in 16 18; do
  for SIDE in base head; do
    if [ "$SIDE" = base ]; then ROOTD="$WT"; BIN_SIDE="$WT/target/release"; else ROOTD="$PWD"; BIN_SIDE="$PWD/target/release"; fi
    PLOG="/tmp/kp4n-${SIDE}-e${K}.log"
    PRE="$(psi_now)"
    ( cd "$ROOTD" && CARGO_TARGET_DIR="$ROOTD/target" QUIET_MAX_S=300 bash scripts/sumcheck-baseline.sh --points "$K" --tag "kp4n-$SIDE" > "$PLOG" 2>&1 )
    RC=$?
    POST="$(psi_now)"
    [ $RC -eq 0 ] || { tail -15 "$PLOG"; die "prove $SIDE e$K rc=$RC"; }
    EX=$(grep -c '^RUSAGE_EXIT 0' "$PLOG"); [ "$EX" = 1 ] || die "prove $SIDE e$K RUSAGE_EXIT"
    RD="$ROOTD/benches/prove-rate/attack-sumcheck/kp4n-$SIDE/run/fibonacci-scale.e$K"
    SHAP=$(sha256sum "$RD/proof.bin" | cut -c1-64)
    if [ -z "${SHA[$K]:-}" ]; then SHA[$K]="$SHAP";
    elif [ "${SHA[$K]}" != "$SHAP" ]; then die "byteid $SIDE e$K: $SHAP != ${SHA[$K]}"; fi
    WALL=$(awk '$1=="RUSAGE_WALL_MS"{print $2}' "$PLOG")
    CPU=$(awk '$1=="RUSAGE_CPU_S"{print $2}' "$PLOG")
    RSS=$(awk '$1=="RUSAGE_PEAK_RSS_BYTES"{print $2}' "$PLOG")
    BYTES=$(stat -c%s "$RD/proof.bin")
    CYCS=$(python3 -c "print(2**$K)")
    echo "KP4N-ROW side=$SIDE e=$K psi=$PRE->$POST wall_ms=$WALL cpu_s=$CPU proof_bytes=$BYTES rss_bytes=$RSS cyc_per_s=$(python3 -c "print(f'{$CYCS/($WALL/1000):.0f}')") sha=$SHAP"
    grep -E '^\[c3-timing\] +(pcs:commit|pcs:batch|vs:outer|prove_vs|enc:stream-split)' "$PLOG" | sed 's/^/    /' || true
  done
  cp "$PWD/benches/prove-rate/attack-sumcheck/kp4n-head/run/fibonacci-scale.e$K/proof.bin" \
     "/tmp/kp4n-head-e$K-proof.bin" 2>/dev/null || true
done
ok "paired proves complete; proof shas identical base-vs-head at e16+e18"

echo "==KP4N[3/3] cleanup"
cleanup_worktree "$WT"
echo "KP4N-PASS"
