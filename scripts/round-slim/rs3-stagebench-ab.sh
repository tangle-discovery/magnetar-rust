#!/usr/bin/env bash
# rs3-stagebench-ab.sh — DECISION-GRADE stage-local A/B for RS-3: the
# shout stage alone, in-process (magnetar-stage-bench), interleaved
# base,head xN at e16 and e18. The whole-prove A/B (rs3-ab.sh) is
# PSI-confounded at hot host slices (unchanged stages moved by the
# same +30-50% as shout there); this isolates the one stage RS-3
# touches. PSI disclosed per invocation.
# Usage: rs3-stagebench-ab.sh <iters>   (e.g. rs3-stagebench-ab.sh 7)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ITERS="${1:?iters}"
BASE_REF="${RS3_BASE:-c646ca0a}"
W=/tmp/opencode/rs3-sb
rm -rf "$W"; mkdir -p "$W"
LOGS="$ROOT/rs3-gate-logs"; mkdir -p "$LOGS"

echo "== build HEAD (isolated target dir)"
( cd "$ROOT" && CARGO_TARGET_DIR="$W/head-target" cargo build --release --offline --locked \
    --bin magnetar-stage-bench >"$LOGS/sb-head-build.log" 2>&1 ) || { echo "RS3-SB FAIL head build" >&2; exit 1; }

echo "== build BASE $BASE_REF (isolated target dir + worktree)"
BASE_SHA=$(git -C "$ROOT" rev-parse --verify "$BASE_REF^{commit}" 2>/dev/null) || { echo "RS3-SB FAIL base ref" >&2; exit 1; }
git -C "$ROOT" worktree prune
# stale registrations from a crashed attempt block re-add; prune first
git -C "$ROOT" worktree add --detach "$W/base" "$BASE_SHA" >>"$LOGS/sb-base-fetch.log" 2>&1 || { echo "RS3-SB FAIL base worktree" >&2; exit 1; }
# identical HARNESS code both sides: cherry-pick the shout-only knob onto
# the base worktree (metrics-harness-only commit; no protocol change)
git -C "$W/base" -c user.email=sb@local -c user.name=sb cherry-pick -n 21f3788 >>"$LOGS/sb-base-fetch.log" 2>&1 || { echo "RS3-SB FAIL base harness cherry-pick" >&2; exit 1; }
( cd "$W/base" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/base-target" \
    cargo build --release --offline --locked --bin magnetar-stage-bench >"$LOGS/sb-base-build.log" 2>&1 ) \
    || { echo "RS3-SB FAIL base build" >&2; exit 1; }

HB="$W/head-target/release"; BB="$W/base-target/release"
ELF16="$ROOT/guests/scale/bin/fibonacci-scale.e16.elf"
ELF18="$ROOT/guests/scale/bin/fibonacci-scale.e18.elf"
one() { # <bin> <tag>
  local BIN="$1" TAG="$2" PSI
  PSI=$(awk '/^some/ {print $2}' /proc/pressure/cpu 2>/dev/null || echo "?")
  local OUT16 OUT18
  OUT16=$(env MAGNETAR_THREADS=6 MAGNETAR_SB_SHOUT_ONLY=1 "$BIN/magnetar-stage-bench" "$ELF16" 16 2>/dev/null | grep '^prove_shout')
  OUT18=$(env MAGNETAR_THREADS=6 MAGNETAR_SB_SHOUT_ONLY=1 "$BIN/magnetar-stage-bench" "$ELF18" 18 2>/dev/null | grep '^prove_shout')
  echo "$OUT16" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
  echo "$OUT18" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
}

echo "== interleaved shout-stage A/B x$ITERS at e16+e18 (A=base rc14, B=rs3 HEAD)"
for i in $(seq 1 "$ITERS"); do
  one "$BB" "A-base"
  one "$HB" "B-rs3"
done | tee "$W/sb-raw.txt"

python3 - "$W/sb-raw.txt" <<'EOF'
import sys, statistics
rows = []
for line in open(sys.argv[1]):
    p = dict(x.split('=') for x in line.split()[1:])
    rows.append((p['log'], line.split()[1], int(p['shout_ms']), float(p['psi'])))
for log in ('16', '18'):
    b = [r[2] for r in rows if r[0] == log and r[1] == 'A-base']
    h = [r[2] for r in rows if r[0] == log and r[1] == 'B-rs3']
    if not b or not h:
        continue
    pairs = [(bb, hh) for bb, hh in zip(b, h)]
    ratios = [bb / hh for bb, hh in pairs if hh]
    bp = [f"{bb}/{hh}" for bb, hh in pairs]
    print(f"SHOUT e{log}: base_ms={[x for x in b]} head_ms={[x for x in h]}")
    print(f"SHOUT e{log}: pairs base/head ms {bp}")
    print(f"SHOUT e{log}: MEDIAN base={statistics.median(b):.0f} head={statistics.median(h):.0f} ratio={statistics.median(b)/statistics.median(h):.3f}x pair_ratios={[f'{r:.3f}' for r in ratios]} median_pair={statistics.median(ratios):.3f}x")
EOF
git -C "$ROOT" worktree remove --force "$W/base" >/dev/null 2>&1 || true
echo "RS3-SB: DONE"
