#!/usr/bin/env bash
# verify-e20.sh — the e20 rung of the verify ladder (owner: verify-scale lead).
#
# Runs at the committed HEAD on a Beelink through beelink-gate:
#   wait for a quiet host -> build -> fibonacci-scale e20 preprocess+prove
#   (MAGNETAR_TIMING) -> verify x9 medians + one timing run -> re-time
#   e12/e16/e18 (already-committed artifacts) on the SAME quiet host ->
#   emit everything as one base64 tar on stdout.
#
# The verify medians are only meaningful if the host is quiet when they
# run: the e12/e16/e18 first pass caught neighbor jobs (verify runs
# 106..7504 ms for identical work; [lag-fused] per-thread stragglers
# 15..212 ms). This script sleeps until /proc/pressure/cpu some_avg10
# < QUIET (or QUIET_MAX_S elapses) before each timing block.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
GUEST=fibonacci-scale
K=20
OUT="$ROOT/benches/verify-scale"
D="$OUT/e$K"
QUIET="${QUIET:-25}"
QUIET_MAX_S="${QUIET_MAX_S:-1800}"

wait_quiet() { # label
  local t0=$(date +%s) v
  while :; do
    v="$(awk '/^some avg10/{print int($4)}' /proc/pressure/cpu 2>/dev/null || echo 0)"
    [ "$v" -lt "$QUIET" ] && return 0
    if [ $(( $(date +%s) - t0 )) -ge "$QUIET_MAX_S" ]; then
      echo "wait_quiet($1): giving up after ${QUIET_MAX_S}s (psi=$v)" >&2; return 1
    fi
    sleep 15
  done
}

echo "=== verify-e20: build"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || exit 1
[ -f "$ROOT/guests/scale/bin/$GUEST.e$K.elf" ] || \
  "$ROOT/guests/scale/build.sh" --points "$K" --shapes "$GUEST" >&2 || exit 1

SEED_HEX="$(cat "$OUT/seed.txt" | sed 's/seed_hex=//')"
echo "=== verify-e20: seed $SEED_HEX"
mkdir -p "$D"
python3 - "$SEED_HEX" "$D/seed.bin" <<'EOF'
import sys
open(sys.argv[2], "wb").write(bytes.fromhex(sys.argv[1]))
EOF
ELF="$ROOT/guests/scale/bin/$GUEST.e$K.elf"
if [ ! -f "$D/proof.bin" ]; then
  echo "=== verify-e20: preprocess + prove (MAGNETAR_TIMING=1)"
  "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" > "$D/preprocess.log" 2>&1 || exit 2
  MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || { echo "e20 prove FAILED rc=$?" >&2; exit 2; }
fi

verify_block() { # k label -> medians into $OUT/retime-e<k>.txt
  local k="$1" d="$OUT/e$k"
  local runs=() w
  wait_quiet "verify e$k" || true
  for _ in 1 2 3 4 5 6 7 8 9; do
    w="$(python3 "$ROOT/scripts/peak_rss.py" "$BIN/magnetar-verify" --vk "$d/vk.bin" \
         --cycles "$((1 << k))" --proof "$d/proof.bin" --public "$d/public.json" \
         2>/dev/null | grep -oP '^WALL_MS \K[0-9]+' || echo 0)"
    runs+=("$w")
  done
  wait_quiet "timing e$k" || true
  MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$d/vk.bin" \
    --cycles "$((1 << k))" --proof "$d/proof.bin" --public "$d/public.json" \
    > "$d/verify-timing.log" 2>&1 || { echo "e$k verify FAILED" >&2; return 2; }
  printf 'e%s runs=%s\n' "$k" "$(printf '%s,' "${runs[@]}")" | tee -a "$OUT/retime.txt"
}

for k in 20 12 16 18; do verify_block "$k" || exit 2; done

read -r LOG2T RET PB <<EOF
$(python3 -c "
b=open('$D/proof.bin','rb').read()
assert b[:4]==b'MAGP'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'), len(b))")
EOF
echo "e20: log2T=$LOG2T retired=$RET proof=${PB}B"
grep -a '^WALL_MS \|^PEAK_RSS_BYTES ' "$D/prove.log" | tee -a "$OUT/retime.txt"
echo "=== verify-e20: emitting artifacts (base64 tar, stdout)"
( cd "$ROOT" && tar czf - benches/verify-scale ) | base64 -w 0
echo
echo "=== verify-e20: done"
