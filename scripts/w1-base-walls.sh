#!/usr/bin/env bash
# w1-base-walls.sh — BASE-only stage walls (e16+e18) at the pinned pre-W1
# fork point ec55dbe: companion to w1-head-walls.sh (separate jobs on a
# thrashed host; compare on CPU-seconds + same-day walls). Retention-checked
# worktree lifecycle; asserts 2/2 clean prove exits.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "W1AB-FAIL: no root" >&2; exit 1; }
BASE_SHA="${BASE_SHA:-22e2b5b}"
POINTS="${POINTS:-16 18}"
WT=/tmp/w1-base-wt
die() { echo "W1AB-FAIL: $*" >&2; exit 1; }
ok() { echo "W1AB-OK $*"; }
cleanup_worktree() {
  local W="$1"
  if [ -e "$W" ]; then
    local BYTES; BYTES="$(du -sb "$W" 2>/dev/null | cut -f1)"
    rm -rf "$W/target" || die "cleanup $W: rm target rc=$?"
    if git worktree remove --force "$W" >/dev/null 2>&1; then
      echo "W1AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN} mode=git-worktree"
    else
      git worktree prune >/dev/null 2>&1 || true
      rm -rf "$W" || die "cleanup $W: rm rc=$?"
      echo "W1AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN} mode=rm+prune"
    fi
    [ ! -e "$W" ] || die "cleanup $W: path still present"
  else
    echo "W1AB-CLEANUP_OK $W already-absent removed_bytes=0"
  fi
}
cleanup_worktree "$WT"
git worktree add --detach "$WT" "$BASE_SHA" >/dev/null 2>&1 || die "worktree add"
( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" \
    && timeout 600 cargo build --release --offline --locked >"$WT/build.log" 2>&1 ) \
  || { tail -8 "$WT/build.log" 2>/dev/null; cleanup_worktree "$WT"; die "base build (600s cap)"; }
ok "base build ($BASE_SHA)"
cp scripts/sumcheck-baseline.sh "$WT/scripts/" || die "copy script"
( cd "$WT" && CARGO_TARGET_DIR="$WT/target" QUIET_MAX_S=90 \
    bash scripts/sumcheck-baseline.sh --points "$POINTS" --tag w1-base-walls \
    > /tmp/w1c-base.log 2>&1 ) || { cleanup_worktree "$WT"; die "base walls harness rc"; }
# scale-level byte-identity evidence: capture proof shas BEFORE cleanup
NPTS=$(echo $POINTS | wc -w)
: > /tmp/w1c-base-shas.txt
for K in $POINTS; do
  P="$WT/benches/prove-rate/attack-sumcheck/w1-base-walls/run/fibonacci-scale.e$K/proof.bin"
  [ -f "$P" ] && echo "BASE_PROOF_SHA e$K $(sha256sum "$P" | cut -c1-64)" | tee -a /tmp/w1c-base-shas.txt \
    || echo "BASE_PROOF_SHA e$K MISSING" | tee -a /tmp/w1c-base-shas.txt
done
cleanup_worktree "$WT"
EX=$(grep -c '^RUSAGE_EXIT 0' /tmp/w1c-base.log)
{ [ "$EX" -eq "$NPTS" ]; } || { grep -E '^RUSAGE_EXIT|FAILED|REJECT' /tmp/w1c-base.log; die "base walls $EX/$NPTS"; }
grep -E "=== prove|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|verify OK" /tmp/w1c-base.log
echo "--- per-round (bw:rK / vsr):"
grep -E "^\[mpcs-round\] +bw:r[0-9] +[0-9]|^\[vsr\] (instance|row)" /tmp/w1c-base.log | head -70
echo "--- WALLS-SUMMARY-BASE (final compact block):"
grep -E "^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|^PBATCH |proof bytes" /tmp/w1c-base.log
cat /tmp/w1c-base-shas.txt
ok "base walls $EX/$NPTS"
echo "W1AB-BASE-WALLS-PASS"
