#!/usr/bin/env bash
# e20-attribution.sh — stage-wall attribution for prover-core-parallelism.
#
# Produces, at the committed HEAD, on a Beelink:
#   - e18 prove with MAGNETAR_TIMING=1, default threads
#   - e18 prove with MAGNETAR_THREADS=1 (per-stage wall diff => which stages
#     already scale; byte-identity of the two proofs checked with cmp)
#   - e20 prove (2^20 true-trace) with MAGNETAR_TIMING=1, default threads
#   - verify x3 per size against the preprocess vk
#   - input identity (sha256), proof sizes/hashes, host facts
#
# Usage (from the repo root): bash benches/prove-scale/e20-attribution.sh
set -euo pipefail
ROOT="$(pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"

echo "HEAD $(git -C "$ROOT" rev-parse HEAD)"
echo "BIN_DIR $BIN"
echo "DATE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "NPROC $(nproc)"
echo "CPU_MAX $(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo unknown)"
echo "MEM_MAX $(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo unknown)"

cargo build --release --offline --locked
ls -la "$BIN/magnetar-prove" "$BIN/magnetar-preprocess" "$BIN/magnetar-verify"

W="$(mktemp -d /tmp/e20attr.XXXXXX)"
trap 'rm -rf "$W"' EXIT
head -c 32 /dev/urandom > "$W/in.bin"
echo "INPUT_SHA256 $(sha256sum "$W/in.bin" | cut -d" " -f1)"

for e in 18 20; do
  G="$ROOT/guests/scale/bin/fibonacci-scale.e$e.elf"
  K=$((1 << e))
  [ -f "$G" ] || { echo "missing $G" >&2; exit 1; }
  "$BIN/magnetar-preprocess" --program "$G" --vk "$W/vk$e.bin"
  echo "VK${e}_SHA256 $(sha256sum "$W/vk$e.bin" | cut -d" " -f1)"

  /usr/bin/time -f "PROVE_E${e}_DEF wall=%es rss=%MKB user=%Us" \
    env MAGNETAR_TIMING=1 "$BIN/magnetar-prove" --program "$G" \
    --input "$W/in.bin" --cycles "$K" --proof "$W/p$e.bin" \
    --public "$W/pub$e.json" 2> "$W/e$e.def.err"

  if [ "$e" = 18 ]; then
    /usr/bin/time -f "PROVE_E18_T1 wall=%es rss=%MKB user=%Us" \
      env MAGNETAR_TIMING=1 MAGNETAR_THREADS=1 "$BIN/magnetar-prove" \
      --program "$G" --input "$W/in.bin" --cycles "$K" \
      --proof "$W/p18t1.bin" --public "$W/pub18t1.json" 2> "$W/e18.t1.err"
    cmp "$W/p18.bin" "$W/p18t1.bin" && echo "E18_T1_BYTEID IDENTICAL"
  fi

  for i in 1 2 3; do
    /usr/bin/time -f "VERIFY_E${e}_R$i wall=%es rss=%MKB" \
      "$BIN/magnetar-verify" --vk "$W/vk$e.bin" --cycles "$K" \
      --proof "$W/p$e.bin" --public "$W/pub$e.json"
  done
  echo "PROOF_E${e}_SHA256 $(sha256sum "$W/p$e.bin" | cut -d" " -f1)"
  echo "PROOF_E${e}_BYTES $(stat -c %s "$W/p$e.bin")"
  echo "=== e$e default-threads stage table ==="
  grep "c3-timing" "$W/e$e.def.err" || true
  python3 "$ROOT/benches/prove-scale/attr_aggregate.py" "$W/e$e.def.err"
  if [ -f "$W/e18.t1.err" ]; then
    echo "=== e18 MAGNETAR_THREADS=1 stage table ==="
    grep "c3-timing" "$W/e18.t1.err" || true
    python3 "$ROOT/benches/prove-scale/attr_aggregate.py" "$W/e18.t1.err"
  fi
done
echo "ATTR_DONE"
