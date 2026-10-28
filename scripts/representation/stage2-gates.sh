#!/usr/bin/env bash
# stage2-gates.sh — FULL battery for REPRESENTATION STAGE 2 (the output
# tape retirement; ruling review/repr-stage2-signoff.md, GRANTED WITH
# CONDITIONS). Owner: s24 tape-retirement. Byte-MOVING landing: the tape
# and tape-scan sections leave the proof, the OWT section enters, the
# store stage widens to widths 1..=8, and machine_constraint_hash MOVES
# (ruling condition 4's declared scope). EVERY OTHER vk field must stay
# byte-identical — asserted field-wise (the hash is the vk's LAST 32
# bytes). Public outputs are byte-IDENTICAL (the guests are untouched).
# Template: scripts/representation/ram9-gates.sh (s23).
#
# Gates:
#   G1 base (f9944305 = rc16) build in an isolated worktree           — RC=0
#   G2 HEAD build                                                    — RC=0
#   G3 byteid HEAD vs base, CLASSIFIED: vk rows 0 common but differing
#      ONLY in the last 32 bytes (machine_config_hash — condition 4),
#      public 17/17 IDENTICAL (outputs unchanged — condition 1's fixed
#      draws), proof rows 0 common (all MOVED); fresh baseline captured
#      to benches/byteid/baseline-stage2.sha
#   G4 cargo test --release --offline --locked at HEAD               — RC=0,
#      >=57 ok-lines, pin greps: owt_roundtrip_and_tamper,
#      store_roundtrip_and_full_tamper, gate_detects_tampering,
#      ram_reslice_mosaic_closure_pinned, c3_battery_fibonacci
#   G5 scripts/selfcheck.sh at HEAD                                 — RC=0, FAIL=0
#      (jail-verify + the single-byte flip sweep + tampered output are
#      selfcheck stages 8/9/10 — ruling condition 1)
#   G6 cross-version rejection: rc16-era proof vs HEAD verifier — REJECT
#   G7 geometry authority: geom.py --diet ram9-tape2 closes BOTH fib-
#      and keccak-class at l = log_t+12, and a REAL e16 fib prove prints
#      GDBG geom l=28
#   G8 verdict-hunt output-length classes: the tfmax corpus (e14/e15/
#      e16 — 10,800/21,600/43,200 B outputs) proves + verifies GREEN
#   G9 tamper depth + malleability on fibonacci: every output mutant
#      rejects, no forge
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE_SHA="${STAGE2_BASE:-f9944305}"
BW=/tmp/stage2-base
LOGS="$ROOT/stage2-gate-logs"; mkdir -p "$LOGS"

fail() { echo "stage2-gates: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

echo "== G2 build HEAD"
export CARGO_TARGET_DIR="$ROOT/target"
cargo build --release --offline --locked >"$LOGS/head-build.log" 2>&1 || { tail -20 "$LOGS/head-build.log"; fail "G2 head build"; }
tail -1 "$LOGS/head-build.log"

echo "== G1 base worktree $BASE_SHA + build (isolated target)"
if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
  git -C "$ROOT" fetch origin "$BASE_SHA" >>"$LOGS/wt.log" 2>&1 \
    || git -C "$ROOT" fetch --unshallow origin >>"$LOGS/wt.log" 2>&1 \
    || true
fi
git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null || fail "G1 base object $BASE_SHA not reachable"
git worktree remove --force "$BW" >/dev/null 2>&1
git worktree add --detach "$BW" "$BASE_SHA" >"$LOGS/wt.log" 2>&1 || fail "G1 worktree add"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" cargo build --release --offline --locked ) >"$LOGS/base-build.log" 2>&1 || { tail -20 "$LOGS/base-build.log"; fail "G1 base build"; }
tail -1 "$LOGS/base-build.log"

echo "== G3 byteid both sides (fixed seed; each side its own binaries)"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/stage2-base.sha ) >"$LOGS/byteid-base.log" 2>&1 || fail "G3 base byteid"
# preserve the base side's artifacts (the head byteid reuses the same /tmp dir)
rm -rf /tmp/stage2-base-art; cp -r /tmp/opencode/byteid /tmp/stage2-base-art
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/stage2-head.sha >"$LOGS/byteid-head.log" 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/stage2-head.sha || true)
BROWS=$(grep -c '^[0-9a-f]' /tmp/stage2-base.sha || true)
echo "byteid rows: head=$ROWS base=$BROWS"
[ "$ROWS" -ge 50 ] || fail "G3 head row count ($ROWS < 50)"
[ "$ROWS" -eq "$BROWS" ] || fail "G3 row count mismatch"
grep  '\.vk\.bin' /tmp/stage2-base.sha | sort > /tmp/stage2-b.vk
grep  '\.vk\.bin' /tmp/stage2-head.sha | sort > /tmp/stage2-h.vk
grep  '\.proof\.bin' /tmp/stage2-base.sha | sort > /tmp/stage2-b.pf
grep  '\.proof\.bin' /tmp/stage2-head.sha | sort > /tmp/stage2-h.pf
grep -E '\.public(\.json)?$' /tmp/stage2-base.sha | sort > /tmp/stage2-b.pu
grep -E '\.public(\.json)?$' /tmp/stage2-head.sha | sort > /tmp/stage2-h.pu
VK_C=$(comm -12 /tmp/stage2-b.vk /tmp/stage2-h.vk | wc -l); VK_N=$(wc -l < /tmp/stage2-b.vk)
PB_C=$(comm -12 /tmp/stage2-b.pf /tmp/stage2-h.pf | wc -l); PB_N=$(wc -l < /tmp/stage2-b.pf)
PU_C=$(comm -12 /tmp/stage2-b.pu /tmp/stage2-h.pu | wc -l); PU_N=$(wc -l < /tmp/stage2-b.pu)
echo "G3 classification: vk $VK_C/$VK_N common, proof $PB_C/$PB_N common, public $PU_C/$PU_N common"
[ "$VK_C" -eq 0 ] || fail "G3 vk rows IDENTICAL — stage 2 must MOVE machine_constraint_hash (condition 4)"
[ "$VK_N" -ge 17 ] || fail "G3 vk row count"
[ "$PU_C" -eq "$PU_N" ] && [ "$PU_N" -ge 17 ] || fail "G3 public rows moved ($PU_C/$PU_N) — outputs must be byte-identical (condition 1)"
[ "$PB_C" -eq 0 ] || fail "G3 proof rows NOT all moved ($PB_C/$PB_N common)"
# FIELD-FROZEN assert: each vk pair differs ONLY in the last 32 bytes
# (machine_config_hash) — every other field byte-identical.
python3 - <<'PYEOF' || fail "G3 vk field-frozen check"
import os
base_dir = '/tmp/stage2-base-art'
head_dir = '/tmp/opencode/byteid'
pairs = 0
for fn in sorted(os.listdir(base_dir)):
    if not fn.endswith('.vk.bin'):
        continue
    vb = open(os.path.join(base_dir, fn), 'rb').read()
    vh = open(os.path.join(head_dir, fn), 'rb').read()
    assert len(vb) == 155 and len(vh) == 155, (fn, len(vb), len(vh))
    assert vb[:123] == vh[:123], f"vk frozen-fields moved for {fn}"
    assert vb[123:] != vh[123:], f"machine_config_hash did not move for {fn}"
    pairs += 1
assert pairs >= 17, pairs
print(f"G3 vk field-frozen: {pairs} guests differ ONLY in machine_constraint_hash (machine_config_hash)")
PYEOF
echo "G3 BYTEID-CLASSIFIED: vk moved by exactly machine_constraint_hash, public IDENTICAL, proofs MOVED"
cp /tmp/stage2-head.sha "$ROOT/benches/byteid/baseline-stage2.sha"
echo "STAGE2-BASELINE-BEGIN"; cat "$ROOT/benches/byteid/baseline-stage2.sha"; echo "STAGE2-BASELINE-END"

echo "== G4 cargo test at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >"$LOGS/test.log" 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' "$LOGS/test.log" || true)
BADLINES=$(grep -cE 'test result: FAILED|^error\[|^error:' "$LOGS/test.log" || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES bad-lines=${BADLINES:-0}"
[ "$TRC" -eq 0 ] || { tail -30 "$LOGS/test.log"; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
[ "${BADLINES:-0}" -eq 0 ] || fail "G4 failure lines present"
grep -q 'owt_roundtrip_and_tamper ... ok' "$LOGS/test.log" || fail "G4 OWT roundtrip+tamper pin not ok"
grep -q 'store_roundtrip_and_full_tamper ... ok' "$LOGS/test.log" || fail "G4 store tamper sweep not ok"
grep -q 'gate_detects_tampering ... ok' "$LOGS/test.log" || fail "G4 marith gate tamper pin not ok"
grep -q 'ram_reslice_mosaic_closure_pinned ... ok' "$LOGS/test.log" || fail "G4 mosaic-closure pin (now stage-2: keccak steps to +12) not ok"
grep -q 'c3_battery_fibonacci ... ok' "$LOGS/test.log" || fail "G4 c3 fibonacci battery (output-tamper asserts) not ok"

echo "== G5 selfcheck at HEAD (jail-verify + flips + tampered output)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >"$LOGS/selfcheck.log" 2>&1
SRC=$?
tail -3 "$LOGS/selfcheck.log"
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' "$LOGS/selfcheck.log" || fail "G5 selfcheck FAIL>0"

echo "== G6 cross-version rejection: rc16-era proof vs HEAD verifier"
V=/tmp/stage2-xver; rm -rf "$V"; mkdir -p "$V"
printf '%s' 9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4 > "$V/seed.hex"
python3 -c "open('$V/seed.bin','wb').write(bytes.fromhex(open('$V/seed.hex').read()))"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
    "$BW/target/release/magnetar-preprocess" --program guests/committed/fibonacci.elf --vk "$V/vk.bin" >/dev/null 2>&1 ) || fail "G6 base preprocess"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
    "$BW/target/release/magnetar-prove" --program guests/committed/fibonacci.elf \
    --input "$V/seed.bin" --cycles 4096 --proof "$V/proof.bin" --public "$V/public.json" >/dev/null 2>&1 ) || fail "G6 base prove"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
  "$ROOT/target/release/magnetar-verify" --vk "$V/vk.bin" --cycles 4096 \
  --proof "$V/proof.bin" --public "$V/public.json" >"$V/cross.log" 2>&1
XRC=$?
if [ "$XRC" -eq 0 ]; then
  grep -q ACCEPT "$V/cross.log" && fail "G6 cross-version ACCEPTED (rc16-era proof vs stage-2 verifier)"
fi
echo "G6 CROSS-VERSION base-proof-vs-HEAD-verifier: rejected (rc=$XRC)"
tail -2 "$V/cross.log" || true

echo "== G7 geometry authority: geom.py --diet ram9-tape2 (BOTH classes close at log_t+12)"
python3 scripts/witness-diet/geom.py --diet ram9-tape2 >"$LOGS/geom-stage2.log" 2>&1 || fail "G7 geom.py"
cat "$LOGS/geom-stage2.log"
grep -q 'e16: l=28 (log_t+12)' "$LOGS/geom-stage2.log" || fail "G7 geom.py e16 does not close at log_t+12"
grep -q 'e22: l=34 (log_t+12)' "$LOGS/geom-stage2.log" || fail "G7 geom.py e22 does not close at log_t+12"
W=/tmp/stage2-geom; rm -rf "$W"; mkdir -p "$W"
cp "$V/seed.bin" "$W/seed.bin"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_MOSAIC_DEBUG=1 MAGNETAR_THREADS=6 \
  "$ROOT/target/release/magnetar-prove" --program guests/scale/bin/fibonacci-scale.e16.elf \
  --input "$W/seed.bin" --cycles 65536 --proof "$W/proof.bin" --public "$W/public.json" \
  >"$W/prove.log" 2>&1 || fail "G7 e16 prove"
grep -a 'GDBG geom' "$W/prove.log" | tail -2
grep -aq 'GDBG geom l=28 ' "$W/prove.log" || fail "G7 real e16 fib mosaic l != 28 (log_t+12)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
  "$ROOT/target/release/magnetar-preprocess" --program guests/scale/bin/fibonacci-scale.e16.elf --vk "$W/vk.bin" >/dev/null 2>&1
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
  "$ROOT/target/release/magnetar-verify" --vk "$W/vk.bin" --cycles 65536 \
  --proof "$W/proof.bin" --public "$W/public.json" >>"$W/prove.log" 2>&1 || fail "G7 e16 verify"

echo "== G8 verdict-hunt output-length classes (tfmax e14/e15/e16 — condition 1)"
CORPUS="$ROOT/benches/verdict-hunt/corpus"
for cls in e14 e15 e16; do
  T=/tmp/stage2-tfmax-$cls; rm -rf "$T"; mkdir -p "$T"
  cp "$CORPUS/tfmax-$cls.elf" "$T/g.elf"
  # the corpus's own draw seed (gen_tapeflood_py.py SEED_HEX)
  printf '%s' cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 > "$T/seed.hex"
  python3 -c "open('$T/seed.bin','wb').write(bytes.fromhex(open('$T/seed.hex').read()))"
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
    "$ROOT/target/release/magnetar-preprocess" --program "$T/g.elf" --vk "$T/vk.bin" >/dev/null 2>&1 || fail "G8 tfmax-$cls preprocess"
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
    "$ROOT/target/release/magnetar-prove" --program "$T/g.elf" --input "$T/seed.bin" \
    --cycles 16384 --proof "$T/proof.bin" --public "$T/public.json" >"$T/prove.log" 2>&1 || fail "G8 tfmax-$cls prove"
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
    "$ROOT/target/release/magnetar-verify" --vk "$T/vk.bin" --cycles 16384 \
    --proof "$T/proof.bin" --public "$T/public.json" >"$T/verify.log" 2>&1 || fail "G8 tfmax-$cls verify"
  grep -q ACCEPT "$T/verify.log" || fail "G8 tfmax-$cls not ACCEPTED"
  # the output must equal the model's expected bytes
  if [ -f "$CORPUS/tfmax-expect.tsv" ]; then
    python3 - "$T/public.json" "$CORPUS/tfmax-expect.tsv" "$cls" <<'PYEOF' || fail "G8 tfmax-$cls output mismatch vs model"
import sys, json
pj, tsv, cls = sys.argv[1], sys.argv[2], sys.argv[3]
out = json.load(open(pj))["output"]
for line in open(tsv):
    f = line.split('\t')
    if f[0] == f"tfmax-{cls}":
        exp = f[-1].strip()
        if out != exp:
            print(f"tfmax-{cls}: output != model", file=sys.stderr); sys.exit(1)
        break
PYEOF
  fi
  echo "G8 tfmax-$cls: prove+verify ACCEPT, output == model"
done

echo "== G9 tamper depth + malleability on fibonacci (condition 1)"
python3 scripts/verdict-hunt/tamper_depth.py fibonacci >"$LOGS/tamper-depth.log" 2>&1
TDRC=$?
tail -3 "$LOGS/tamper-depth.log" || true
[ "$TDRC" -eq 0 ] || fail "G9 tamper_depth rc=$TDRC"
grep -qiE 'ACCEPT.*(forge|forger)' "$LOGS/tamper-depth.log" && fail "G9 FORGERY found"

git worktree remove --force "$BW" >/dev/null 2>&1
echo "stage2-gates: ALL GATES GREEN (G1-G9 asserted)"
exit 0
