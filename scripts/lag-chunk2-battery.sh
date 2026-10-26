#!/usr/bin/env bash
# lag-chunk2-battery.sh — peer-4 chunk-2 gate battery, ONE admission:
#   1. full release test suite (cargo test --release --offline --locked)
#   2. selfcheck (the 14-stage ruler)
#   3. byteid A/B vs the pre-change baseline worktree (0c666d3 = chunk-1
#      HEAD; verifier-only change => vk/proof/public sha rows must be
#      IDENTICAL)
#   4. lag-ab-ladder.sh (verify A/B: SIMD sweep vs MAGNETAR_LAG_SIMD=0,
#      e12 + e20 true-trace, one prove per shape)
# Modeled on the s6/d1 battery pattern (isolated baseline worktree with
# its own CARGO_TARGET_DIR, byteid.sh never builds binaries itself,
# unique $$ paths, EXIT-trap worktree cleanup).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BASE_REF="${BASE_REF:-0c666d3}"
RES=0

echo "=== battery identity ==="
git rev-parse HEAD
git log --oneline -1
echo "baseline: $BASE_REF ($(git rev-parse --short "$BASE_REF" 2>/dev/null || echo MISSING))"
uname -sr -m; nproc

echo "=== [1/4] cargo test --release --offline --locked ==="
if cargo test --release --offline --locked 2>&1 | tee /tmp/opencode/lagc2-test-$$.log | grep -E "^test result" ; then
  echo "[1/4] tests OK ($(grep -c 'ok$' /tmp/opencode/lagc2-test-$$.log || true) result lines)"
else
  echo "[1/4] tests FAIL"; RES=1
fi

echo "=== [2/4] selfcheck ==="
if bash scripts/selfcheck.sh 2>&1 | tee /tmp/opencode/lagc2-selfcheck-$$.log | tail -4; then
  echo "[2/4] selfcheck OK"
else
  echo "[2/4] selfcheck FAIL"; RES=1
fi

echo "=== [3/4] byteid A/B vs $BASE_REF ==="
WT="/tmp/opencode/lagc2-base-$$"
BLD="/tmp/opencode/lagc2-base-target-$$"
mkdir -p "$BLD"
NEWL=/tmp/opencode/lagc2-new-$$.sha
BASEL=/tmp/opencode/lagc2-base-$$.sha
cleanup() { git worktree remove --force "$WT" >/dev/null 2>&1 || true; }
trap cleanup EXIT
if git worktree add --detach "$WT" "$BASE_REF" >/dev/null 2>&1; then
  # baseline leg: isolated target dir (build + byteid inside the worktree)
  if (cd "$WT" && CARGO_TARGET_DIR="$BLD" cargo build --release --offline --locked >/dev/null 2>&1 \
       && CARGO_TARGET_DIR="$BLD" bash scripts/byteid.sh "$BASEL" >/dev/null 2>&1); then
    echo "baseline byteid rows: $(grep -c '^[0-9a-f]' "$BASEL")"
  else
    echo "baseline leg FAILED (build/byteid)"; RES=1
  fi
  # new leg: ROOT binaries (already built by selfcheck stage)
  if bash scripts/byteid.sh "$NEWL" >/dev/null 2>&1; then
    echo "new byteid rows: $(grep -c '^[0-9a-f]' "$NEWL")"
  else
    echo "new leg FAILED (byteid)"; RES=1
  fi
  if [ -s "$BASEL" ] && [ -s "$NEWL" ]; then
    if diff -u "$BASEL" "$NEWL" >/tmp/opencode/lagc2-byteid-diff-$$.txt; then
      echo "[3/4] byteid IDENTICAL ($(grep -c '^[0-9a-f]' "$NEWL") rows)"
    else
      echo "[3/4] byteid DIFFERS — see /tmp/opencode/lagc2-byteid-diff-$$.txt"; RES=1
      head -20 /tmp/opencode/lagc2-byteid-diff-$$.txt
    fi
  fi
else
  echo "worktree add FAILED for $BASE_REF"; RES=1
fi

echo "=== [4/4] lag-ab-ladder (verify A/B e12/e20) ==="
if bash scripts/lag-ab-ladder.sh 2>&1 | tee /tmp/opencode/lagc2-ladder-$$.log; then
  echo "[4/4] ladder OK"
else
  echo "[4/4] ladder FAIL (see log)"; RES=1
fi

echo "=== battery result: RES=$RES ==="
exit $RES
