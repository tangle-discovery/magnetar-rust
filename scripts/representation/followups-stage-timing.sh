#!/usr/bin/env bash
# followups stage-timing probe: prove keccak e20 with MAGNETAR_TIMING and
# print the wall/CPU plus every shout-stage mark.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=/tmp/opencode/st; mkdir -p "$W"
cd "$ROOT"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR=/tmp/opencode/st-tgt cargo build --release --offline --locked >/dev/null 2>&1
BIN=/tmp/opencode/st-tgt/release
ELF="$ROOT/guests/scale/bin/keccak-f1600-scale.e20.elf"
ls -la "$ELF" || exit 1
printf '%s' cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 > "$W/s.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/s.hex').read().strip()))"
env MAGNETAR_THREADS=6 "$BIN/magnetar-preprocess" --program "$ELF" --vk "$W/vk.bin" >/dev/null 2>&1
env MAGNETAR_THREADS=6 MAGNETAR_TIMING=1 "$BIN/magnetar-prove" --program "$ELF" --input "$W/seed.bin" --cycles $((1 << 20)) --proof "$W/proof.bin" --public "$W/p.json" > "$W/prove.log" 2>&1
echo "prove rc=$?"
grep -E "WALL_MS|CPU_MS" "$W/prove.log" | tail -2
echo "== shout marks"
grep -iE "shout" "$W/prove.log" | tail -8
echo "== stage table head"
grep -E "c3-timing|STAGE" "$W/prove.log" | tail -12
env "$BIN/magnetar-verify" --vk "$W/vk.bin" --cycles $((1 << 20)) --proof "$W/proof.bin" --public "$W/p.json" > "$W/v.log" 2>&1
grep -c ACCEPT "$W/v.log" || true
exit 0
