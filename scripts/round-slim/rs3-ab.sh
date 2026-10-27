#!/usr/bin/env bash
# rs3-ab.sh — interleaved prove A/B for RS-3 (the H1+H2+H4 shout
# merge), base = c646ca0a (rc14 fork) vs HEAD. Paired-CPU decision
# columns (MEASUREMENT RULE ADDITION s13-gen2: CPU_MS, not wall
# medians) + the tp:* / shout stage walls disclosed per run (the win's
# locus is the shout sub-marks: shout:H124 replaces shout:H1+H2+H4).
# RS-3 does NOT move the vk: asserted IDENTICAL.
# Usage: rs3-ab.sh <k> <iters>   (e.g. rs3-ab.sh 18 3)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
K="${1:?k}"; ITERS="${2:?iters}"
BASE_REF="${RS3_BASE:-c646ca0a}"
W=/tmp/opencode/rs3-ab
rm -rf "$W"; mkdir -p "$W/head" "$W/base"
LOGS="$ROOT/rs3-gate-logs"; mkdir -p "$LOGS"
SEED_HEX="c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"
THREADS=6
CYCLES=$((1 << K))
ELF="$ROOT/guests/scale/bin/fibonacci-scale.e$K.elf"
[ -f "$ELF" ] || { echo "RS3-AB FAIL: missing $ELF" >&2; exit 1; }
printf '%s' "$SEED_HEX" | python3 -c 'import sys; h=sys.stdin.read().strip(); assert len(h)==64; open(sys.argv[1],"wb").write(bytes.fromhex(h))' "$W/seed.bin"

echo "== build HEAD (isolated target dir)"
( cd "$ROOT" && CARGO_TARGET_DIR="$W/head-target" cargo build --release --offline --locked \
    >"$LOGS/ab-head-build.log" 2>&1 ) || { echo "RS3-AB FAIL head build" >&2; exit 1; }

echo "== build BASE $BASE_REF (isolated target dir + worktree)"
BASE_SHA=$(git -C "$ROOT" rev-parse --verify "$BASE_REF^{commit}" 2>/dev/null) || { echo "RS3-AB FAIL base ref" >&2; exit 1; }
echo "BASE resolved: $BASE_SHA"
git -C "$ROOT" worktree add --detach "$W/base" "$BASE_SHA" >>"$LOGS/ab-base-fetch.log" 2>&1 || { echo "RS3-AB FAIL base worktree" >&2; exit 1; }
( cd "$W/base" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/base-target" \
    cargo build --release --offline --locked >"$LOGS/ab-base-build.log" 2>&1 ) || { echo "RS3-AB FAIL base build" >&2; exit 1; }

HB="$W/head-target/release"; BB="$W/base-target/release"
prove_one() { # <bin> <tag> <outdir>
  local BIN="$1" TAG="$2" D="$3"
  mkdir -p "$D"
  env MAGNETAR_THREADS=$THREADS MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$W/seed.bin" \
    --cycles "$CYCLES" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || { echo "RS3-AB FAIL $TAG prove" >&2; exit 1; }
  local WALL RSS PSI CPU
  WALL=$(grep '^WALL_MS' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  RSS=$(grep '^PEAK_RSS_BYTES' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  CPU=$(grep '^CPU_MS' "$D/prove.log" | tail -1 | cut -d' ' -f2)
  PSI=$(awk '/^some/ {print $2}' /proc/pressure/cpu 2>/dev/null || echo "?")
  echo "RUN $TAG k=$K wall_ms=$WALL cpu_ms=$CPU peak_rss_bytes=$RSS proof_bytes=$(stat -c%s "$D/proof.bin") psi_cpu_some_avg10=$PSI"
}
verify_one() { # <bin> <vk> <dir> <tag>
  local BIN="$1" VK="$2" D="$3" TAG="$4"
  env MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-verify" --vk "$VK" --cycles "$CYCLES" \
    --proof "$D/proof.bin" --public "$D/public.json" > "$D/verify.log" 2>&1
  grep -q 'ACCEPT' "$D/verify.log" || { echo "RS3-AB FAIL verify $TAG" >&2; exit 1; }
  echo "VERIFY $TAG wall_ms=$(grep '^WALL_MS' "$D/verify.log" | tail -1 | cut -d' ' -f2)"
}

# preprocess once per side (RS-3 must NOT move the vk: assert IDENTICAL)
env MAGNETAR_THREADS=$THREADS "$HB/magnetar-preprocess" --program "$ELF" --vk "$W/head/vk.bin" >/dev/null 2>&1
env MAGNETAR_THREADS=$THREADS "$BB/magnetar-preprocess" --program "$ELF" --vk "$W/base/vk.bin" >/dev/null 2>&1
cmp -s "$W/head/vk.bin" "$W/base/vk.bin" \
  && echo "vk IDENTICAL across versions (RS-3 is proof-format-only)" \
  || { echo "RS3-AB FAIL: vk moved (RS-3 must not move the vk)"; exit 1; }

echo "== interleaved A/B x$ITERS at e$K (A=base rc14, B=rs3 HEAD)"
for i in $(seq 1 "$ITERS"); do
  prove_one "$BB"  "A-base" "$W/base/run$i"
  prove_one "$HB"  "B-rs3"  "$W/head/run$i"
done
echo "== verifies (last run each side)"
verify_one "$HB" "$W/head/vk.bin" "$W/head/run$ITERS" "head-self"
verify_one "$BB" "$W/base/vk.bin" "$W/base/run$ITERS" "base-self"
# cross-version rejection: base-era proof (6-SC shout wire) vs HEAD verifier
if "$HB/magnetar-verify" --vk "$W/head/vk.bin" --cycles "$CYCLES" \
    --proof "$W/base/run$ITERS/proof.bin" --public "$W/base/run$ITERS/public.json" \
    >"$W/cross.log" 2>&1; then
  echo "RS3-AB FAIL: cross-version ACCEPTED (base proof vs HEAD verifier)"; exit 1
else
  echo "CROSS-VERSION base-proof-vs-head-verifier: rejected (ok)"
fi

python3 - "$W" "$K" <<'EOF'
import sys, glob, statistics
w = sys.argv[1]; k = sys.argv[2]
def nums(side):
    walls, cpus, rsses, pbytes = [], [], [], []
    for d in sorted(glob.glob(f"{w}/{side}/run*"), key=lambda p: int(p.split("run")[-1])):
        log = open(f"{d}/prove.log").read()
        wall = int(log.split("WALL_MS ")[1].split("\n")[0]) if "WALL_MS " in log else None
        cpu = int(log.split("CPU_MS ")[1].split("\n")[0]) if "CPU_MS " in log else None
        rss = int(log.split("PEAK_RSS_BYTES ")[1].split("\n")[0])
        walls.append(wall); cpus.append(cpu); rsses.append(rss)
        pbytes.append(len(open(f"{d}/proof.bin","rb").read()))
    return walls, cpus, rsses, pbytes
bw, bc, br, bp = nums("base"); hw, hc, hr, hp = nums("head")
for side, walls, cpus, rss, pb in (("base", bw, bc, br, bp), ("head", hw, hc, hr, hp)):
    med = statistics.median(walls)
    medc = statistics.median(cpus) if cpus[0] is not None else -1
    print(f"MEDIAN {side} e{k}: wall_ms={med:.0f} cpu_ms={medc:.0f} rss_gib={statistics.median(rss)/2**30:.3f} proof_kib={statistics.median(pb)/1024:.1f} cyc_per_s={2**int(k)*1000.0/med:,.0f}")
if hc[0] is not None and len(bw) == len(hw):
    ratios = [b/h for b, h in zip(bw, hw) if h]
    cratios = [b/h for b, h in zip(bc, hc) if h]
    for i, (r, cr) in enumerate(zip(ratios, cratios), 1):
        print(f"PAIR {i}: wall base/head = {r:.3f}x  cpu base/head = {cr:.3f}x")
    print(f"SPEEDUP rs3-vs-rc14 e{k}: wall_median={statistics.median(bw)/statistics.median(hw):.3f}x cpu_median={statistics.median(bc)/statistics.median(hc):.3f}x cpu_pairs={[f'{r:.3f}' for r in cratios]}")
print(f"RSS delta: {(statistics.median(hr)-statistics.median(br))/2**30:+.3f} GiB ({100*(statistics.median(hr)/statistics.median(br)-1):+.1f}%)")
print(f"PROOF delta: {statistics.median(hp)-statistics.median(bp):+.0f} B ({100*(statistics.median(hp)/statistics.median(bp)-1):+.2f}%)")
EOF
echo "== stage tables (EVERY run per side; [c3-timing] seconds)"
for side in base head; do
  for i in $(seq 1 "$ITERS"); do
    echo "-- $side run$i:"; grep '\[c3-timing\]' "$W/$side/run$i/prove.log" || true
  done
done
echo "== tp:* + shout stage walls distilled (base carries shout:H1/H2/H4; head carries the merged shout:H124)"
for side in base head; do
  for i in $(seq 1 "$ITERS"); do
    echo "-- $side run$i: $(grep -aoE '\[c3-timing\] (tp:S[0-9]+|shout:H[0-9]+) [0-9.]+ s' "$W/$side/run$i/prove.log" | tr '\n' ' ')"
  done
done
git -C "$ROOT" worktree remove --force "$W/base" >/dev/null 2>&1 || true
echo "RS3-AB: DONE"
