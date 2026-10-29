#!/usr/bin/env bash
# followups-isolate.sh — RUNG A isolation check: at the comp-evaluation-fix
# commit the proofs must be BYTE-IDENTICAL to rc21 (9c8965e5) for every
# byteid-corpus guest (vk + proof + public). The fix is value-neutral
# (pc-direct Comp1H evaluation, scatter-index lookups, the exact char-2
# zero-skip): same round messages -> same transcript -> same bytes.
# RUNG B (the shadow batch) then moves proofs by design; this script is
# the A-isolation evidence, run before B lands.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE_SHA="${STAGE3_BASE:-9c8965e5}"
W=/tmp/opencode/fu-isolate
LOGS="$ROOT/stage3-gate-logs"; mkdir -p "$LOGS"
rm -rf "$W"; mkdir -p "$W"

echo "== build HEAD"
( cd "$ROOT" && CARGO_TARGET_DIR="$W/head-target" cargo build --release --offline --locked \
    >"$LOGS/fu-head-build.log" 2>&1 ) || { echo "FOLLOWUPS-ISOLATE FAIL head build" >&2; exit 1; }

echo "== base $BASE_SHA worktree + build"
if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
  git -C "$ROOT" fetch origin "$BASE_SHA" >>"$LOGS/fu-base-fetch.log" 2>&1 || true
fi
git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null || { echo "FOLLOWUPS-ISOLATE FAIL base object" >&2; exit 1; }
git -C "$ROOT" worktree remove --force "$W/base" >/dev/null 2>&1 || true
git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
git -C "$ROOT" worktree add --detach "$W/base" "$BASE_SHA" >>"$LOGS/fu-base-fetch.log" 2>&1 \
  || { echo "FOLLOWUPS-ISOLATE FAIL base worktree" >&2; exit 1; }
( cd "$W/base" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/base-target" \
    cargo build --release --offline --locked >"$LOGS/fu-base-build.log" 2>&1 ) \
  || { echo "FOLLOWUPS-ISOLATE FAIL base build" >&2; exit 1; }

echo "== byteid both sides"
( cd "$W/base" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/base-target" \
    bash scripts/byteid.sh "$W/base.sha" ) >"$LOGS/fu-byteid-base.log" 2>&1 \
  || { echo "FOLLOWUPS-ISOLATE FAIL base byteid" >&2; exit 1; }
rm -rf "$W/base-art"; cp -r /tmp/opencode/byteid "$W/base-art"
( cd "$ROOT" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/head-target" \
    bash scripts/byteid.sh "$W/head.sha" ) >"$LOGS/fu-byteid-head.log" 2>&1 \
  || { echo "FOLLOWUPS-ISOLATE FAIL head byteid" >&2; exit 1; }

ROWS=$(grep -c '^[0-9a-f]' "$W/head.sha" || true)
BROWS=$(grep -c '^[0-9a-f]' "$W/base.sha" || true)
echo "byteid rows: head=$ROWS base=$BROWS"
[ "$ROWS" -ge 50 ] || { echo "FOLLOWUPS-ISOLATE FAIL row count ($ROWS)" >&2; exit 1; }
[ "$ROWS" -eq "$BROWS" ] || { echo "FOLLOWUPS-ISOLATE FAIL row mismatch" >&2; exit 1; }
for kind in vk.bin proof.bin public.json; do
  grep -F "$kind" "$W/base.sha" | sort > "$W/b.$kind"
  grep -F "$kind" "$W/head.sha" | sort > "$W/h.$kind"
  N=$(wc -l < "$W/h.$kind")
  C=$(comm -12 "$W/b.$kind" "$W/h.$kind" | wc -l)
  echo "kind=$kind common=$C/$N"
  [ "$C" -eq "$N" ] || { echo "FOLLOWUPS-ISOLATE FAIL: $kind NOT byte-identical ($C/$N)" >&2; exit 1; }
done
echo "FOLLOWUPS-ISOLATE: ALL BYTE-IDENTICAL vs $BASE_SHA (vk + proofs + publics, $ROWS rows)"
git -C "$ROOT" worktree remove --force "$W/base" >/dev/null 2>&1 || true
