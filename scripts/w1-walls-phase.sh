#!/usr/bin/env bash
# w1-walls-phase.sh — phase 2 of the strict W1 gate: back-to-back e16/e18
# stage walls (base ec55dbe pre-W1 vs HEAD) + full workspace tests at HEAD.
# Same assertion discipline; each prove exit asserted (RUSAGE_EXIT 0 x2 per
# side); cleanup retention-checked with du-measured bytes.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "W1AB-FAIL: no root" >&2; exit 1; }
BASE_SHA="${BASE_SHA:-ec55dbe}"
STAGES="16 18"
WT=/tmp/w1-base-wt
die() { echo "W1AB-FAIL: $*" >&2; exit 1; }
ok() { echo "W1AB-OK $*"; }
cleanup_worktree() {
  local W="$1"
  if [ -e "$W" ]; then
    local BYTES; BYTES="$(du -sb "$W" 2>/dev/null | cut -f1)"
    rm -rf "$W/target" || die "cleanup $W: rm target rc=$?"
    [ ! -e "$W/target" ] || die "cleanup $W: target still present"
    if git worktree remove --force "$W" >/dev/null 2>&1; then
      echo "W1AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN} mode=git-worktree"
    else
      # stale/foreign registration (e.g. created by a different gate
      # checkout before a preemption): rm the path and prune records.
      git worktree prune >/dev/null 2>&1 || true
      rm -rf "$W" || die "cleanup $W: rm rc=$?"
      echo "W1AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN} mode=rm+prune"
    fi
    [ ! -e "$W" ] || die "cleanup $W: path still present"
  else
    echo "W1AB-CLEANUP_OK $W already-absent removed_bytes=0"
  fi
}

echo "==P2[1/4] base walls (e16+e18, $BASE_SHA pre-W1)"
cleanup_worktree "$WT"
git worktree add --detach "$WT" "$BASE_SHA" >/dev/null 2>&1 || die "worktree add"
( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" \
    && cargo build --release --offline --locked >"$WT/build.log" 2>&1 ) \
  || { tail -5 "$WT/build.log" 2>/dev/null; die "base build"; }
cp scripts/sumcheck-baseline.sh "$WT/scripts/" || die "copy baseline script"
( cd "$WT" && CARGO_TARGET_DIR="$WT/target" QUIET_MAX_S=600 \
    bash scripts/sumcheck-baseline.sh --points "$STAGES" --tag w1-p2-base \
    > /tmp/w1b-p2-base.log 2>&1 ) || die "base walls harness rc"
EX=$(grep -c '^RUSAGE_EXIT 0' /tmp/w1b-p2-base.log)
[ "$EX" -eq 2 ] || { grep -E '^RUSAGE_EXIT|FAILED|REJECT' /tmp/w1b-p2-base.log; die "base walls $EX/2"; }
echo "--- BASE walls:"
grep -E "=== prove|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|verify OK" /tmp/w1b-p2-base.log
ok "base walls 2/2"
cleanup_worktree "$WT"

echo "==P2[2/4] head walls (e16+e18)"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --offline --locked >/dev/null 2>&1 || die "head build"
QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "$STAGES" --tag w1-p2-head \
  > /tmp/w1b-p2-head.log 2>&1 || die "head walls harness rc"
EX=$(grep -c '^RUSAGE_EXIT 0' /tmp/w1b-p2-head.log)
[ "$EX" -eq 2 ] || { grep -E '^RUSAGE_EXIT|FAILED|REJECT' /tmp/w1b-p2-head.log; die "head walls $EX/2"; }
echo "--- HEAD walls:"
grep -E "=== prove|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|verify OK" /tmp/w1b-p2-head.log
ok "head walls 2/2"

echo "==P2[3/4] per-round A/B (e16 [mpcs-round] bw:rK)"
echo "--- BASE:"; grep -E "^\[mpcs-round\] +bw:r[0-9] +[0-9]" /tmp/w1b-p2-base.log | head -32
echo "--- HEAD:"; grep -E "^\[mpcs-round\] +bw:r[0-9] +[0-9]" /tmp/w1b-p2-head.log | head -32

echo "==P2[4/4] full workspace tests at HEAD"
cargo test --release --offline --locked >/tmp/w1b-p2-tests.log 2>&1 || true
BINS=$(grep -cE '^test result: ok' /tmp/w1b-p2-tests.log)
FAILED=$(grep -cE '^test result: FAILED' /tmp/w1b-p2-tests.log || true)
ERRS=$(grep -cE 'error\[|error:' /tmp/w1b-p2-tests.log || true)
[ "$FAILED" -eq 0 ] && [ "$ERRS" -eq 0 ] && [ "$BINS" -ge 50 ] \
  || { grep -E '^test result: FAILED|error\[' /tmp/w1b-p2-tests.log | head -5; die "tests (ok-bins=$BINS failed=$FAILED errs=$ERRS)"; }
ok "workspace tests ($BINS ok-bins, 0 failed)"
echo "W1AB-PHASE2-PASS"
