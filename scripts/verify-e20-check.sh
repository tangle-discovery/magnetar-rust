#!/usr/bin/env bash
# verify-e20-check.sh — verify-only e20 companion (NO prove; owner: verify-scale lead).
#
# If benches/verify-scale/e20/proof.bin exists on THIS Beelink (left by a
# completed verify-e20.sh request in the persistent worktree), run the
# x9 verify medians + timing block and emit the artifacts tarball; else
# exit 3 WITHOUT proving (the lead decides where the prove lives).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT="$ROOT/benches/verify-scale"
D="$OUT/e20"
[ -f "$D/proof.bin" ] || { echo "e20 proof.bin NOT present on this beelink; exiting 3 (no prove)" >&2; exit 3; }
echo "=== verify-e20-check: build (incremental)"
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" || exit 1
QUIET="${QUIET:-25}" QUIET_MAX_S="${QUIET_MAX_S:-1800}"
wait_quiet() {
  local t0=$(date +%s) v
  while :; do
    v="$(awk '/^some avg10/{print int($4)}' /proc/pressure/cpu 2>/dev/null || echo 0)"
    [ "$v" -lt "$QUIET" ] && return 0
    if [ $(( $(date +%s) - t0 )) -ge "$QUIET_MAX_S" ]; then echo "wait_quiet: giving up (psi=$v)" >&2; return 1; fi
    sleep 15
  done
}
verify_block() {
  local k="$1" d="$OUT/e$k" runs=() w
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
for k in "$@"; do verify_block "$k" || exit 2; done
python3 -c "
b=open('$D/proof.bin','rb').read()
assert b[:4]==b'MAGP'
print('e20 proof_bytes=%d log2T=%d retired=%d' % (len(b), int.from_bytes(b[8:12],'little'), int.from_bytes(b[12:16],'little')))"
echo "=== verify-e20-check: emitting artifacts (base64 tar, stdout)"
( cd "$ROOT" && tar czf - benches/verify-scale ) | base64 -w 0
echo
echo "=== verify-e20-check: done"
