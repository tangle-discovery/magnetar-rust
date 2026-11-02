#!/usr/bin/env bash
# check-all-guests-probes.sh — the verify-growth team's probe-level ruler (companion of the root's scripts/check-all-guests.sh) over ALL 15
# delivered guests at one request (default --cycles 4096), mirroring the hidden
# check's per-workload stages:
#   preprocess (vk < 4096 B) -> prove with a fresh random 32-byte seed ->
#   output == the independent Python reference (scripts/referee/models.py plus
#   the token model of artifacts/reference-rv64i/compare.py) -> jailed verify
#   (a directory holding only vk/proof/public, program absent) ACCEPT ->
#   rejection probes, each must exit nonzero: three single-byte flips (header,
#   middle, tail), the public output changed, the proof against another
#   program's key, a changed --cycles request.
# Prints one table row per guest, which verifier check caught each probe, and
# ONE summary line:
#   CHECK-ALL-GUESTS-PROBES commit=<sha> cycles=N accept=15/15 reject=90/90 output_equal=15/15 FAIL=0
# Exit 0 only when FAIL=0.
#
# Usage: scripts/check-all-guests-probes.sh [--cycles N] [--guests "a b c"] [--build]
#        [--out DIR] [--keep]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
CYCLES=4096
GUESTS=""
BUILD=0
OUT=""
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --cycles) CYCLES="$2"; shift 2;;
    --guests) GUESTS="$2"; shift 2;;
    --build) BUILD=1; shift;;
    --out) OUT="$2"; shift 2;;
    --keep) KEEP=1; shift;;
    *) echo "unknown arg $1" >&2; exit 2;;
  esac
done
if [ "$BUILD" = 1 ]; then
  cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >/dev/null 2>&1 || { echo "build FAILED" >&2; exit 1; }
fi
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b (build first: cargo build --release --offline --locked)" >&2; exit 1; }
done
if [ -z "$GUESTS" ]; then
  GUESTS="$(python3 -c "import json;print(' '.join(json.load(open('$ROOT/magnetar.json'))['guests'].keys()))")"
fi
if [ -z "$OUT" ]; then
  OUT="$(mktemp -d /tmp/check-all-guests.XXXXXX)"
  [ "$KEEP" = 1 ] || trap 'rm -rf "$OUT"' EXIT
else
  mkdir -p "$OUT"
fi
COMMIT="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
HOST="$(lscpu 2>/dev/null | awk -F: '/Model name/{gsub(/^ +/,"",$2);print $2;exit}')"
NCPU="$(nproc 2>/dev/null || echo ?)"
echo "check-all-guests-probes: commit=$COMMIT cycles=$CYCLES host=\"$HOST\" cpus=$NCPU verify_sha256=$(sha256sum "$BIN/magnetar-verify" | cut -c1-16) prove_sha256=$(sha256sum "$BIN/magnetar-prove" | cut -c1-16)"

# Independent Python reference for every workload's output bytes.
reference_output() { # <guest-name> <seed-hex>
  python3 - "$ROOT" "$1" "$2" <<'PYEOF'
import sys, os
root, name, seedhex = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(root, "scripts", "referee"))
from models import MODELS
seed = bytes.fromhex(seedhex)
def token_model(name, s):
    vals = [int.from_bytes(s[i:] + s[:i], 'little') for i in (0, 8, 16, 24)]
    sender, to, amount, allowance = vals
    limit = 1 << 256
    enc = lambda v: v.to_bytes(32, 'little')
    if name == 'erc20-mixed-block':
        mask = 0
        for i in range(8):
            a, b, n = i % 4, (i + 1) % 4, s[i]
            if vals[a] >= n and vals[b] + n < limit:
                vals[a] -= n
                vals[b] += n
                mask |= 1 << i
        return mask.to_bytes(8, 'little') + b''.join(map(enc, vals))
    ok = sender >= amount
    if name != 'evm-erc20-transfer':
        ok &= to + amount < limit
    if name == 'erc20-transfer-from':
        ok &= allowance >= amount
    if ok:
        sender -= amount
        to = (to + amount) % limit
        allowance -= amount
    out = int(ok).to_bytes(8, 'little') + enc(sender) + enc(to)
    if name == 'erc20-transfer-from':
        out += enc(allowance)
    return out
if name in MODELS:
    print(MODELS[name](seed).hex())
elif name in ('erc20-transfer', 'erc20-transfer-from', 'erc20-mixed-block', 'evm-erc20-transfer'):
    print(token_model(name, seed).hex())
else:
    print("NO-REFERENCE")
PYEOF
}

wall_ms() { # runs the command, prints "rc wall_ms" on stdout, stderr to $ERRF
  python3 - "$ERRF" "$@" <<'PYEOF'
import subprocess, sys, time
errf = sys.argv[1]
t = time.perf_counter()
p = subprocess.run(sys.argv[2:], capture_output=True, text=True)
ms = (time.perf_counter() - t) * 1000
open(errf, "w").write(p.stderr + p.stdout)
print(p.returncode, f"{ms:.1f}")
PYEOF
}

reason() { grep -o 'REJECT — .*' "$ERRF" | head -1 | sed 's/REJECT — //' | cut -c1-70; }

FAIL=0; ACC=0; NGUEST=0; REJ=0; NPROBE=0; EQ=0
printf '| guest | retired | log2T | proof B | vk B | verify ms (cold, warm med3) | honest | probes | output |\n'
printf '|---|---|---|---|---|---|---|---|---|\n'
PREV_VK=""
for g in $GUESTS; do
  NGUEST=$((NGUEST+1))
  ELF="$(python3 -c "import json;print(json.load(open('$ROOT/magnetar.json'))['guests']['$g'])")"
  ELF="$ROOT/$ELF"
  D="$OUT/$g"; mkdir -p "$D/jail"; ERRF="$D/err.txt"
  head -c 32 /dev/urandom > "$D/seed.bin"
  SEEDHEX="$(od -An -tx1 "$D/seed.bin" | tr -d ' \n')"
  echo "seed=$SEEDHEX" > "$D/seed.txt"
  # preprocess
  if ! "$BIN/magnetar-preprocess" --program "$ELF" --vk "$D/vk.bin" >"$D/preprocess.log" 2>&1; then
    FAIL=$((FAIL+1)); printf '| %s | - | - | - | - | - | PREPROCESS-FAIL %s | - | - |\n' "$g" "$(head -c 60 "$D/preprocess.log")"; continue
  fi
  VKB=$(stat -c%s "$D/vk.bin")
  [ "$VKB" -lt 4096 ] || { FAIL=$((FAIL+1)); echo "!! $g vk $VKB B >= 4096"; }
  # prove
  if ! "$BIN/magnetar-prove" --program "$ELF" --input "$D/seed.bin" --cycles "$CYCLES" --proof "$D/proof.bin" --public "$D/public.json" >"$D/prove.log" 2>&1; then
    FAIL=$((FAIL+1)); printf '| %s | - | - | - | %s | - | PROVE-FAIL %s | - | - |\n' "$g" "$VKB" "$(grep -o 'error.*\|retired.*\|exceed.*' "$D/prove.log" | head -1 | cut -c1-60)"; continue
  fi
  PB=$(stat -c%s "$D/proof.bin")
  read -r LOG2T RET <<EOF
$(python3 -c "
b=open('$D/proof.bin','rb').read()
print(int.from_bytes(b[8:12],'little') if b[:4]==b'MAGP' else -1, int.from_bytes(b[12:16],'little') if b[:4]==b'MAGP' else -1)")
EOF
  # output == reference
  GOT="$(python3 -c "import json;print(json.load(open('$D/public.json'))['output'])")"
  INP="$(python3 -c "import json;print(json.load(open('$D/public.json'))['input'])")"
  WANT="$(reference_output "$g" "$SEEDHEX")"
  if [ "$GOT" = "$WANT" ] && [ "$INP" = "$SEEDHEX" ]; then EQ=$((EQ+1)); OUTS="EQUAL"; else FAIL=$((FAIL+1)); OUTS="MISMATCH got=$GOT want=$WANT"; fi
  # jailed honest verify: cold, then 3 warm
  cp "$D/vk.bin" "$D/proof.bin" "$D/public.json" "$D/jail/"
  read -r RC COLD <<EOF
$(cd "$D/jail" && wall_ms "$BIN/magnetar-verify" --vk vk.bin --cycles "$CYCLES" --proof proof.bin --public public.json)
EOF
  WARM=()
  for _ in 1 2 3; do
    read -r RCW W <<EOF
$(cd "$D/jail" && wall_ms "$BIN/magnetar-verify" --vk vk.bin --cycles "$CYCLES" --proof proof.bin --public public.json)
EOF
    [ "$RCW" = 0 ] || RC=1
    WARM+=("$W")
  done
  MED="$(printf '%s\n' "${WARM[@]}" | sort -n | sed -n 2p)"
  if [ "$RC" = 0 ]; then ACC=$((ACC+1)); HON="ACCEPT"; else FAIL=$((FAIL+1)); HON="REJECTED-HONEST($(reason))"; fi
  # probes
  PR=0; PT=0; CAUGHT=""
  probe() { # <label> <cycles> <proof> <public> <vk>
    PT=$((PT+1)); NPROBE=$((NPROBE+1))
    local lbl="$1" cyc="$2" pf="$3" pub="$4" vk="$5"
    read -r prc _ <<EOF
$(cd "$D/jail" && wall_ms "$BIN/magnetar-verify" --vk "$vk" --cycles "$cyc" --proof "$pf" --public "$pub")
EOF
    if [ "$prc" != 0 ]; then PR=$((PR+1)); REJ=$((REJ+1)); CAUGHT="$CAUGHT$lbl:$(reason); "; else FAIL=$((FAIL+1)); CAUGHT="$CAUGHT$lbl:ACCEPTED!!; "; fi
  }
  for pos in 20 $((PB/2)) $((PB-2)); do
    cp "$D/proof.bin" "$D/jail/flip.bin"
    printf "$(printf '\\x%02x' $(( $(od -An -tu1 -j"$pos" -N1 "$D/proof.bin") ^ 1 )))" | dd of="$D/jail/flip.bin" bs=1 seek="$pos" count=1 conv=notrunc status=none
    probe "flip@$pos" "$CYCLES" flip.bin public.json vk.bin
  done
  python3 - "$D/public.json" "$D/jail/public.bad.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
o = bytearray(bytes.fromhex(d["output"]))
if o: o[0] ^= 1
else: o = bytearray(b"\x01")
d["output"] = o.hex()
json.dump(d, open(sys.argv[2], "w"))
PYEOF
  probe "changed-output" "$CYCLES" proof.bin public.bad.json vk.bin
  if [ -n "$PREV_VK" ]; then cp "$PREV_VK" "$D/jail/other-vk.bin"; else
    # first guest: use the next guest's key
    NEXT="$(echo $GUESTS | awk '{print $2}')"; NELF="$ROOT/$(python3 -c "import json;print(json.load(open('$ROOT/magnetar.json'))['guests']['$NEXT'])")"
    "$BIN/magnetar-preprocess" --program "$NELF" --vk "$D/jail/other-vk.bin" >/dev/null 2>&1
  fi
  probe "cross-key" "$CYCLES" proof.bin public.json other-vk.bin
  probe "changed-request" "$((CYCLES*2))" proof.bin public.json vk.bin
  PREV_VK="$D/vk.bin"
  printf '| %s | %s | %s | %s | %s | %s, %s | %s | %s/%s REJECT | %s |\n' "$g" "$RET" "$LOG2T" "$PB" "$VKB" "$COLD" "$MED" "$HON" "$PR" "$PT" "$OUTS"
  echo "  caught: $CAUGHT" | sed 's/; $//'
  echo "$CAUGHT" > "$D/caught.txt"
done
echo "CHECK-ALL-GUESTS-PROBES commit=$COMMIT cycles=$CYCLES accept=$ACC/$NGUEST reject=$REJ/$NPROBE output_equal=$EQ/$NGUEST FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
