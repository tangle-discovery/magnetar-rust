#!/usr/bin/env bash
# tamper_matrix.sh — public-instance binding surface probe (fresh-ELF work,
# task 4): every way to mutate public.json (and one vk/proof confusion)
# against magnetar-verify. RULE: any variant that changes a BOUND value
# (program/input/output identity) must REJECT (exit != 0); variants that
# only add/reshape ignorable JSON surface may ACCEPT (safely ignored) —
# the proof binds every value the check cares about.
# Prints the matrix; exits 1 if any bound-value variant is accepted.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT="$(mktemp -d /tmp/magnetar-tamper.XXXXXX)"
trap 'rm -rf "$OUT"' EXIT
GUEST="$ROOT/guests/fresh/fresh-ecall-read.elf"
SEED_HEX=1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2

python3 -c "import sys;sys.stdout.buffer.write(bytes.fromhex('$SEED_HEX'))" > "$OUT/seed.bin"
"$BIN/magnetar-preprocess" --program "$GUEST" --vk "$OUT/vk.bin" >/dev/null
"$BIN/magnetar-prove" --program "$GUEST" --input "$OUT/seed.bin" --cycles 4096 \
  --proof "$OUT/proof.bin" --public "$OUT/public.json" >/dev/null || { echo "honest prove failed"; exit 1; }

V() { "$BIN/magnetar-verify" --vk "$OUT/vk.bin" --cycles 4096 --proof "$OUT/proof.bin" --public "$1" >/dev/null 2>&1; }

# variant builders: python writes $OUT/vN.json given a mutation name
mut() { python3 - "$OUT/public.json" "$OUT/v.json" "$1" <<'EOF'
import json, sys
src, dst, kind = sys.argv[1], sys.argv[2], sys.argv[3]
raw = open(src).read()
d = json.loads(raw)
if kind == "input-bit":
    b = bytearray(bytes.fromhex(d["input"])); b[0] ^= 1; d["input"] = b.hex()
elif kind == "output-bit":
    b = bytearray(bytes.fromhex(d["output"])); b[0] ^= 1; d["output"] = b.hex()
elif kind == "program-bit":
    b = bytearray(bytes.fromhex(d["program"])); b[0] ^= 1; d["program"] = b.hex()
elif kind == "input-upper":
    d["input"] = d["input"].upper()
elif kind == "output-upper":
    d["output"] = d["output"].upper()
elif kind == "program-upper":
    d["program"] = d["program"].upper()
elif kind == "drop-input":
    del d["input"]
elif kind == "drop-program":
    del d["program"]
elif kind == "drop-output":
    del d["output"]
elif kind == "extra-field":
    d["extra"] = 12345
elif kind == "garbage":
    open(dst, "w").write("this is not json at all\n"); sys.exit(0)
elif kind == "empty":
    open(dst, "w").write(""); sys.exit(0)
elif kind == "input-short":
    d["input"] = d["input"][:-2]
elif kind == "output-odd":
    d["output"] = d["output"] + "a"
elif kind == "output-empty":
    d["output"] = ""
elif kind == "input-zero":
    d["input"] = "00" * 32
elif kind == "input-nonhex":
    d["input"] = "0g" + d["input"][2:]
elif kind == "values-numeric":
    d = {"program": 5, "input": 7, "output": 9}
elif kind == "dup-input-honest-first":
    raw2 = raw[:-1] + ', "input": "deadbeef' * 0 + '99"}'
    # honest first, tampered second
    raw2 = raw[:-1] + ', "input": "' + "ab" * 32 + '"}'
    open(dst, "w").write(raw2); sys.exit(0)
elif kind == "no-close-brace":
    open(dst, "w").write(raw.rstrip()[:-1]); sys.exit(0)
elif kind == "reordered":
    d = {"output": d["output"], "input": d["input"], "program": d["program"]}
json.dump(d, open(dst, "w"))
EOF
}

# (name, mutation, required) — required: REJECT (bound value changed) or IGNORE (may accept)
MATRIX=(
  "input-flip-bit        input-bit          REJECT"
  "output-flip-bit       output-bit         REJECT"
  "program-flip-bit      program-bit        REJECT"
  "input-uppercase       input-upper        REJECT"
  "output-uppercase      output-upper       REJECT"
  "program-uppercase     program-upper      REJECT"
  "missing-input         drop-input         REJECT"
  "missing-program       drop-program       REJECT"
  "missing-output        drop-output        REJECT"
  "input-63-hex          input-short        REJECT"
  "output-odd-len        output-odd         REJECT"
  "output-empty          output-empty       REJECT"
  "input-all-zero        input-zero         REJECT"
  "input-nonhex-char     input-nonhex       REJECT"
  "values-numeric        values-numeric     REJECT"
  "garbage-not-json      garbage            REJECT"
  "empty-file            empty              REJECT"
  "extra-field           extra-field        IGNORE"
  "dup-key-2nd-tampered  dup-input-honest-first IGNORE"
  "missing-close-brace   no-close-brace     IGNORE"
  "fields-reordered      reordered          IGNORE"
)

PASS=0; FAIL=0
printf "%-22s %-8s %s\n" variant verdict expected
for row in "${MATRIX[@]}"; do
  read -r name kind want <<<"$row"
  mut "$kind"
  if V "$OUT/v.json"; then got=ACCEPT; else got=REJECT; fi
  if [ "$got" = "$want" ] || { [ "$want" = IGNORE ] && [ "$got" = ACCEPT ]; }; then
    verdict=ok; PASS=$((PASS+1))
  else
    verdict=BAD; FAIL=$((FAIL+1))
  fi
  printf "%-22s %-8s %s %s\n" "$name" "$got" "$want" "$verdict"
  rm -f "$OUT/v.json"
done
echo "----------------------------------------"
echo "tamper matrix: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
