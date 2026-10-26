#!/usr/bin/env bash
# witness-diet DIET#1 rung-B: interleaved prove A/B, base (rc5 = d8fce12)
# vs HEAD (DIET#1). Two ISOLATED CARGO_TARGET_DIRs (the s6 env-inheritance
# trap): each side builds and runs its own binaries. Usage:
#   diet1-ab.sh <k> <iters>   (e.g. diet1-ab.sh 16 3)
# Prints per-run walls + medians + four numbers per side; asserts every
# prove/verify; exits nonzero on any failure.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
K="${1:?k}"; ITERS="${2:?iters}"
BASE_REF="${DIET1_BASE:-d8fce12}"  # rc5 (short sha resolves post-fetch)
W=/tmp/opencode/diet1-ab
rm -rf "$W"; mkdir -p "$W/head" "$W/base"
LOGS="$ROOT/diet1-gate-logs"; mkdir -p "$LOGS"
SEED_HEX="c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"
THREADS=6
CYCLES=$((1 << K))
ELF="$ROOT/guests/scale/bin/fibonacci-scale.e$K.elf"
[ -f "$ELF" ] || { echo "DIET1-AB FAIL: missing $ELF" >&2; exit 1; }
printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$W/seed.bin"

echo "== build HEAD (isolated target dir)"
( cd "$ROOT" && CARGO_TARGET_DIR="$W/head-target" cargo build --release --offline --locked \
    >"$LOGS/ab-head-build.log" 2>&1 ) || { echo "DIET1-AB FAIL head build" >&2; exit 1; }

echo "== fetch + build BASE $BASE_REF (isolated target dir + worktree)"
git -C "$ROOT" fetch origin runs/magnetar-rust-20261022a/main >"$LOGS/ab-base-fetch.log" 2>&1 || true
BASE_SHA=$(git -C "$ROOT" rev-parse --verify "$BASE_REF^{commit}" 2>/dev/null || true)
if [ -z "$BASE_SHA" ]; then
  echo "base ref $BASE_REF not present after fetch; origins:" >&2
  git -C "$ROOT" log --oneline -3 origin/runs/magnetar-rust-20261022a/main >&2 || true
  echo "DIET1-AB FAIL base ref missing" >&2; exit 1
fi
echo "BASE resolved: $BASE_SHA"
git -C "$ROOT" worktree add --detach "$W/base" "$BASE_SHA" >>"$LOGS/ab-base-fetch.log" 2>&1 || {
  echo "worktree add failed:" >&2; tail -5 "$LOGS/ab-base-fetch.log" >&2
  echo "DIET1-AB FAIL base worktree" >&2; exit 1; }
( cd "$W/base" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/base-target" \
    cargo build --release --offline --locked >"$LOGS/ab-base-build.log" 2>&1 ) || {
  echo "DIET1-AB FAIL base build" >&2; exit 1; }

HB="$W/head-target/release"; BB="$W/base-target/release"
prove_one() { # <bin> <tag> <outdir>
  local BIN="$1" TAG="$2" D="$3"
  mkdir -p "$D"
  env MAGNETAR_THREADS=$THREADS MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$W/seed.bin" \
    --cycles "$CYCLES" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || { echo "DIET1-AB FAIL $TAG prove" >&2; exit 1; }
  local WALL RSS
  WALL=$(grep '^WALL_MS' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  RSS=$(grep '^PEAK_RSS_BYTES' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  echo "RUN $TAG k=$K wall_ms=$WALL peak_rss_bytes=$RSS proof_bytes=$(stat -c%s "$D/proof.bin")"
}
verify_one() { # <bin> <vk> <dir>
  local BIN="$1" VK="$2" D="$3"
  env MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-verify" --vk "$VK" --cycles "$CYCLES" \
    --proof "$D/proof.bin" --public "$D/public.json" > "$D/verify.log" 2>&1
  grep -q 'ACCEPT' "$D/verify.log" || { echo "DIET1-AB FAIL verify $D" >&2; exit 1; }
  echo "VERIFY $D wall_ms=$(grep '^WALL_MS' "$D/verify.log" | tail -1 | cut -d' ' -f2)"
}

# preprocess once per side (vk differs by design: machine_constraint_hash)
env MAGNETAR_THREADS=$THREADS "$HB/magnetar-preprocess" --program "$ELF" --vk "$W/head/vk.bin" >/dev/null 2>&1
env MAGNETAR_THREADS=$THREADS "$BB/magnetar-preprocess" --program "$ELF" --vk "$W/base/vk.bin" >/dev/null 2>&1

echo "== interleaved A/B x$ITERS at e$K (A=base rc5, B=diet1 HEAD)"
for i in $(seq 1 "$ITERS"); do
  prove_one "$BB"  "A-base" "$W/base/run$i"
  prove_one "$HB"  "B-diet" "$W/head/run$i"
done
echo "== verifies (last run each side)"
verify_one "$HB" "$W/head/vk.bin" "$W/head/run$ITERS"
verify_one "$BB" "$W/base/vk.bin" "$W/base/run$ITERS"

python3 - "$W" "$K" <<'EOF'
import sys, glob, statistics, json
w = sys.argv[1]; k = sys.argv[2]
def nums(side):
    walls, rsses, pbytes = [], [], []
    for d in sorted(glob.glob(f"{w}/{side}/run*")):
        log = open(f"{d}/prove.log").read()
        wall = int(log.split("WALL_MS ")[1].split("\n")[0]) if "WALL_MS " in log else None
        rss = int(log.split("PEAK_RSS_BYTES ")[1].split("\n")[0])
        walls.append(wall); rsses.append(rss)
        pbytes.append(len(open(f"{d}/proof.bin","rb").read()))
    return walls, rsses, pbytes
for side in ("base", "head"):
    walls, rss, pb = nums(side)
    med = statistics.median(walls)
    print(f"MEDIAN {side} e{k}: wall_ms={med:.0f} rss_gib={statistics.median(rss)/2**30:.3f} proof_kib={statistics.median(pb)/1024:.1f} cyc_per_s={2**int(k)*1000.0/med:,.0f}")
bw, _, _ = nums("base"); hw, _, _ = nums("head")
print(f"SPEEDUP diet1-vs-rc5 e{k}: {statistics.median(bw)/statistics.median(hw):.3f}x")
EOF
echo "== stage tables (last run per side; [c3-timing] seconds)"
echo "-- A-base:"; grep '\[c3-timing\]' "$W/base/run$ITERS/prove.log" || true
echo "-- B-diet:"; grep '\[c3-timing\]' "$W/head/run$ITERS/prove.log" || true
git -C "$ROOT" worktree remove --force "$W/base" >/dev/null 2>&1 || true
echo "DIET1-AB: DONE"
