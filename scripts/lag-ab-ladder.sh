#!/usr/bin/env bash
# lag-ab-ladder.sh — peer-4 chunk-2 measurement: verify A/B of the SIMD
# terminal sweep (lag_simd) vs the fused-coset kernel on ONE Beelink, same
# proof, same admission — the prover is untouched by the change (verifier
# path only), so one preprocess+prove per shape serves both arms.
#   arm A (sweep):  MAGNETAR_LAG_SIMD=1 (the level-synchronous sweep)
#   arm B (fused):  default dispatch (the fused-coset kernel — round-5 default)
# Shapes: fibsc_e12 and fibsc_e20 (true-trace 2^12 / 2^20 retired cycles).
# Per shape: preprocess, prove (wall+RSS, proof sha/size — the standing
# four numbers' prove row), 3 timed verifies per arm, 1 profiled verify
# per arm (MAGNETAR_TIMING=1 phase ladder on stderr).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
echo "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-<unset>} BIN=$BIN"
W="$(mktemp -d /tmp/lagab.XXXXXX)" || exit 1
trap 'rm -rf "$W"' EXIT
head -c 32 /dev/zero > "$W/seed.bin"

echo "=== identity ==="
git -C "$ROOT" rev-parse HEAD
git -C "$ROOT" log --oneline -1
uname -sr -m; nproc
echo "seed sha256: $(sha256sum "$W/seed.bin" | cut -d' ' -f1)"
echo "cpu: $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2-)"
echo "flags: avx2=$(grep -m1 -o avx2 /proc/cpuinfo >/dev/null && echo y || echo n) vpclmulqdq=$(grep -m1 -o vpclmulqdq /proc/cpuinfo >/dev/null && echo y || echo n) avx512f=$(grep -m1 -o avx512f /proc/cpuinfo >/dev/null && echo y || echo n)"

echo "=== build ==="
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" 2>&1 | tail -2
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b"; exit 1; }
done

hdr() { python3 -c "
b=open('$1','rb').read()
assert b[:4]==b'MAGP', 'bad magic'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'))"; }

shape() { # name elf flag_cycles
  local name="$1" elf="$2" cyc="$3"
  echo "=== shape $name : $elf --cycles $cyc ==="
  local T0=$(date +%s%N)
  "$BIN/magnetar-preprocess" --program "$ROOT/$elf" --vk "$W/vk_$name.bin" || { echo "preprocess FAIL"; return 1; }
  local T1=$(date +%s%N)
  echo "preprocess_ms=$(((T1-T0)/1000000)) vk_bytes=$(stat -c%s "$W/vk_$name.bin")"
  echo "vk sha256: $(sha256sum "$W/vk_$name.bin" | cut -d' ' -f1)"
  T0=$(date +%s%N)
  python3 "$ROOT/scripts/rtime.py" -- "$BIN/magnetar-prove" \
    --program "$ROOT/$elf" --input "$W/seed.bin" --cycles "$cyc" \
    --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >"$W/prove_$name.log" 2>&1 \
    || { echo "prove FAIL"; tail -5 "$W/prove_$name.log"; return 1; }
  T1=$(date +%s%N)
  grep -E '^(ELAPSED_MS|MAX_RSS_KIB)' "$W/prove_$name.log" || true
  echo "prove_wall_ms_incl_rtime=$(((T1-T0)/1000000))"
  echo "proof_bytes=$(stat -c%s "$W/p_$name.bin")"
  echo "proof sha256: $(sha256sum "$W/p_$name.bin" | cut -d' ' -f1)"
  local h; h="$(hdr "$W/p_$name.bin")"
  echo "header: log2_T=${h%% *} retired=${h##* } (flag was $cyc)"
  # A/B verifies: 3 clean per arm, interleaved A,B,A,B,... to equalize drift
  local i A B
  for i in 1 2 3; do
    A=$(date +%s%N)
    env MAGNETAR_LAG_SIMD=1 "$BIN/magnetar-verify" --vk "$W/vk_$name.bin" --cycles "$cyc" \
      --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >/dev/null 2>&1 \
      || { echo "verify[sweep,$i] REJECT"; return 1; }
    B=$(date +%s%N)
    echo "verify_ms[sweep,$i]=$(((B-A)/1000000))"
    A=$(date +%s%N)
    "$BIN/magnetar-verify" --vk "$W/vk_$name.bin" --cycles "$cyc" \
      --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >/dev/null 2>&1 \
      || { echo "verify[fused,$i] REJECT"; return 1; }
    B=$(date +%s%N)
    echo "verify_ms[fused,$i]=$(((B-A)/1000000))"
  done
  # profiled verifies (phase ladders)
  MAGNETAR_TIMING=1 MAGNETAR_LAG_SIMD=1 "$BIN/magnetar-verify" --vk "$W/vk_$name.bin" --cycles "$cyc" \
    --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >/dev/null 2>"$W/vt_sweep_$name.log" \
    && echo "verify[sweep,profile] ACCEPT" || { echo "verify[sweep,profile] REJECT"; return 1; }
  echo "--- sweep phase ladder ($name) ---"
  cat "$W/vt_sweep_$name.log"
  echo "--- end sweep ladder ($name) ---"
  MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$W/vk_$name.bin" --cycles "$cyc" \
    --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >/dev/null 2>"$W/vt_fused_$name.log" \
    && echo "verify[fused,profile] ACCEPT" || { echo "verify[fused,profile] REJECT"; return 1; }
  echo "--- fused phase ladder ($name) ---"
  cat "$W/vt_fused_$name.log"
  echo "--- end fused ladder ($name) ---"
}

# cheap first, expensive last so partial output stays useful
shape fibsc_e12 guests/scale/bin/fibonacci-scale.e12.elf 4096 || true
shape fibsc_e20 guests/scale/bin/fibonacci-scale.e20.elf 1048576 || true
echo "=== lag-ab done ==="
