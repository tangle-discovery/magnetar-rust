#!/usr/bin/env bash
# verify-ladder.sh — verify-growth-closure measurement ladder (peer 4).
#
# Measures verifier wall time across trace length T for two shapes:
#   manifest : guests/fibonacci.elf at --cycles 4096 and 1048576
#              (C3 is trace-driven: the header states the REAL T; the
#              flag is only the prover's run budget — recorded anyway)
#   true     : guests/scale/bin/fibonacci-scale.e12.elf / e20.elf
#              (calibrated so next_pow2(retired) hits 2^12 / 2^20)
# Per shape: preprocess, prove (wall+RSS), proof sha256 + size, header
# (log2_T, retired), 3 timed verifies, and one MAGNETAR_TIMING=1 verify
# whose stderr carries the c3/mpcs phase ladder (the profile).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The gate may redirect cargo's output dir via CARGO_TARGET_DIR (turbo cache):
# resolve binaries exactly like scripts/bench.sh does.
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
echo "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-<unset>} BIN=$BIN"
W="$(mktemp -d /tmp/vladder.XXXXXX)" || exit 1
trap 'rm -rf "$W"' EXIT
head -c 32 /dev/zero > "$W/seed.bin"

echo "=== identity ==="
git -C "$ROOT" rev-parse HEAD
git -C "$ROOT" log --oneline -1
uname -sr -m; nproc
echo "seed sha256: $(sha256sum "$W/seed.bin" | cut -d' ' -f1)"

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
  local lt="${h%% *}" rt="${h##* }"
  echo "header: log2_T=$lt retired=$rt (T=2^$lt, flag was $cyc)"
  # 3 timed verifies (clean env)
  local i A B
  for i in 1 2 3; do
    A=$(date +%s%N)
    "$BIN/magnetar-verify" --vk "$W/vk_$name.bin" --cycles "$cyc" \
      --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >/dev/null 2>&1 \
      || { echo "verify[$i] REJECT"; return 1; }
    B=$(date +%s%N)
    echo "verify_ms[$i]=$(((B-A)/1000000))"
  done
  # profiled verify (phase ladder on stderr)
  MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$W/vk_$name.bin" --cycles "$cyc" \
    --proof "$W/p_$name.bin" --public "$W/pub_$name.json" >/dev/null 2>"$W/vtime_$name.log" \
    && echo "verify[profile] ACCEPT" || { echo "verify[profile] REJECT"; return 1; }
  echo "--- phase ladder ($name) ---"
  cat "$W/vtime_$name.log"
  echo "--- end ladder ($name) ---"
}

# Optional shape filter as $1: "e12" runs only the 2^12 shapes (the fast
# correctness gate), "e20" only the 2^20 ones, no argument runs all four.
# Cheap first, expensive last so partial output stays useful.
FILTER="${1:-all}"
[ "$FILTER" = "all" ] || [ "$FILTER" = "e12" ] || [ "$FILTER" = "e20" ] || {
  echo "usage: verify-ladder.sh [all|e12|e20]"; exit 1; }
[ "$FILTER" = "e20" ] || \
shape fib_m12   guests/fibonacci.elf                 4096    || true
[ "$FILTER" = "e20" ] || \
shape fibsc_e12 guests/scale/bin/fibonacci-scale.e12.elf 4096 || true
[ "$FILTER" = "e12" ] || \
shape fib_m20   guests/fibonacci.elf                 1048576 || true
[ "$FILTER" = "e12" ] || \
shape fibsc_e20 guests/scale/bin/fibonacci-scale.e20.elf 1048576 || true
echo "=== ladder done (filter=$FILTER) ==="
