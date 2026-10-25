#!/usr/bin/env bash
# verify-ladder.sh — the verify-scale ladder (owner: verify-scale lead).
#
# One Beelink-gate request runs the whole ladder at the committed HEAD:
#   build -> scale guests (fibonacci-scale e12/e16/e18) -> fresh random
#   seed -> per point: preprocess -> prove (MAGNETAR_TIMING) -> verify
#   x5 medians (peak_rss.py WALL_MS) -> one MAGNETAR_TIMING verify for
#   sub-stage attribution -> artifacts under benches/verify-scale/e<k>/.
#
# Everything the lead needs to commit is emitted as ONE base64 tarball on
# stdout at the end (artifacts stay on the Beelink otherwise), plus human
# logs on stderr/stdout along the way.
#
# Usage: scripts/verify-ladder.sh [points...]        (default: 12 16 18)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
POINTS="${*:-12 16 18}"
GUEST=fibonacci-scale
OUT="$ROOT/benches/verify-scale"

echo "=== verify-ladder: build (release, offline, locked)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || exit 1
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b" >&2; exit 1; }
done

echo "=== verify-ladder: scale guests for points $POINTS"
MISSING=""
for K in $POINTS; do
  [ -f "$ROOT/guests/scale/bin/$GUEST.e$K.elf" ] || MISSING="yes"
done
if [ -n "$MISSING" ]; then
  "$ROOT/guests/scale/build.sh" --points "$POINTS" --shapes "$GUEST" >&2 || exit 1
fi

SEED_HEX="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
echo "=== verify-ladder: fresh input $SEED_HEX"
printf 'point,log2T_actual,retired,prove_wall_s,prove_peak_rss_gib,proof_bytes,verify_ms_med5,verify_ms_runs\n' > "$OUT/ladder.csv"
echo "seed_hex=$SEED_HEX" > "$OUT/seed.txt"
for K in $POINTS; do
  D="$OUT/e$K"
  mkdir -p "$D"
  python3 - "$SEED_HEX" "$D/seed.bin" <<'EOF'
import sys
open(sys.argv[2], "wb").write(bytes.fromhex(sys.argv[1]))
EOF
  ELF="$ROOT/guests/scale/bin/$GUEST.e$K.elf"
  echo "=== e$K: preprocess"
  "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" > "$D/preprocess.log" 2>&1 || { echo "e$K preprocess FAILED" >&2; exit 2; }
  echo "=== e$K: prove (MAGNETAR_TIMING=1)"
  MAGNETAR_TIMING=1 python3 "$ROOT/scripts/peak_rss.py" \
    "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/prove.log" 2>&1 || { echo "e$K prove FAILED rc=$?" >&2; exit 2; }
  echo "=== e$K: verify x5 (medians) + timing run"
  VT=()
  for _ in 1 2 3 4 5; do
    W="$(python3 "$ROOT/scripts/peak_rss.py" "$BIN/magnetar-verify" --vk "$D/vk.bin" \
         --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
         2>/dev/null | grep -oP '^WALL_MS \K[0-9]+' || echo 0)"
    VT+=("$W")
  done
  MED="$(printf '%s\n' "${VT[@]}" | sort -n | awk '{a[NR]=$1} END {print a[3]}')"
  MAGNETAR_TIMING=1 "$BIN/magnetar-verify" --vk "$D/vk.bin" \
    --cycles "$((1 << K))" --proof "$D/proof.bin" --public "$D/public.json" \
    > "$D/verify-timing.log" 2>&1 || { echo "e$K verify FAILED" >&2; exit 2; }
  read -r LOG2T RET PB <<EOF
$(python3 -c "
b=open('$D/proof.bin','rb').read()
assert b[:4]==b'MAGP'
print(int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little'), len(b))")
EOF
  read -r PW PR < <(grep -oP '^(WALL_MS|PEAK_RSS_BYTES) \K[0-9]+' "$D/prove.log" | tr '\n' ' ')
  echo "e$K: log2T=$LOG2T retired=$RET prove=${PW}ms rss=${PR}B proof=${PB}B verify_med5=${MED}ms runs=$(printf '%s,' "${VT[@]}")"
  echo "$K,$LOG2T,$RET,$(python3 -c "print(f'{$PW/1000:.3f}')"),$(python3 -c "print(f'{$PR/2**30:.3f}')"),$PB,$MED,$(printf '"%s"' "$(printf '%s,' "${VT[@]}")")" >> "$OUT/ladder.csv"
done

echo "=== verify-ladder: manifest"
( cd "$ROOT" && find benches/verify-scale -type f -not -name ANALYSIS.md | sort | xargs sha256sum ) > "$OUT/MANIFEST.sha256" 2>/dev/null || true
cat "$OUT/ladder.csv"
echo "=== verify-ladder: emitting artifacts (base64 tar, stdout)"
( cd "$ROOT" && tar czf - benches/verify-scale ) | base64 -w 0
echo
echo "=== verify-ladder: done"
