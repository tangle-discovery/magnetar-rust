#!/usr/bin/env bash
# check-fit D3: rejection probes over D1 artifacts, all 15 guests.
# (a) flip one byte mid-proof (offset = len/2), expect nonzero exit
# (b) tamper public output hex (flip a hex digit), expect nonzero exit
# (c) verify against a different guest's vk, expect nonzero exit
# usage: d3-reject.sh <repo> <d1dir>
set -u
W="$1"; D="$2"; VERIFY="${CARGO_TARGET_DIR:-$W/target}/release/magnetar-verify"
OUT="$D/d3"; mkdir -p "$OUT"
GUESTS=$(python3 -c "import json;print(' '.join(json.load(open('$W/magnetar.json'))['guests'].keys()))")
res() { printf "%-24s %-12s %s\n" "$1" "$2" "$3" >> "$OUT/d3.txt"; }
: > "$OUT/d3.txt"
for g in $GUESTS; do
  p="$D/p-$g.bin"; pub="$D/pub-$g.json"; vk="$D/vk-$g.bin"
  [ -f "$p" ] || continue
  # (a) byte flip mid-proof
  len=$(stat -c%s "$p"); off=$((len / 2))
  python3 - "$p" "$off" "$OUT/flip-$g.bin" <<'EOF'
import sys
src, off, dst = sys.argv[1], int(sys.argv[2]), sys.argv[3]
b = bytearray(open(src, 'rb').read()); b[off] ^= 0x01
open(dst, 'wb').write(bytes(b))
EOF
  if $VERIFY --vk "$vk" --cycles 4096 --proof "$OUT/flip-$g.bin" --public "$pub" >/dev/null 2>&1; then
    res "$g" flip-mid "!!! ACCEPTED (pos $off) — SOUNDNESS-RELEVANT"; else res "$g" flip-mid "rejected"; fi
  # (b) output tamper: flip first hex digit of output
  python3 - "$pub" "$OUT/pubt-$g.json" <<'EOF'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
d = json.load(open(src))
o = d["output"]
d["output"] = ("0" if o[0] != "0" else "1") + o[1:]
open(dst, "w").write(json.dumps(d) + "\n")
EOF
  if $VERIFY --vk "$vk" --cycles 4096 --proof "$p" --public "$OUT/pubt-$g.json" >/dev/null 2>&1; then
    res "$g" out-tamper "!!! ACCEPTED — SOUNDNESS-RELEVANT"; else res "$g" out-tamper "rejected"; fi
done
# (c) cross-key: each proof vs every OTHER guest's vk (first mismatch suffices per proof, do 2 pairs each)
others=$(echo $GUESTS)
for g in $GUESTS; do
  p="$D/p-$g.bin"; pub="$D/pub-$g.json"
  [ -f "$p" ] || continue
  for h in $GUESTS; do
    [ "$h" = "$g" ] && continue
    if $VERIFY --vk "$D/vk-$h.bin" --cycles 4096 --proof "$p" --public "$pub" >/dev/null 2>&1; then
      res "$g" "cross-vk($h)" "!!! ACCEPTED — SOUNDNESS-RELEVANT"; else res "$g" "cross-vk($h)" "rejected"; fi
    break
  done
done
cat "$OUT/d3.txt"
grep -c "!!!" "$OUT/d3.txt" && echo "SOUNDNESS FINDINGS ABOVE" || echo "all probes rejected as required"
