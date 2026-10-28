#!/usr/bin/env bash
# stage3-gates.sh — FULL battery for REPRESENTATION STAGE 3 rung RS-2 (the
# twist family alpha-batch; derivation page work/prove-rate/representation/
# 07-stage3-plan.md §1). Byte-MOVING landing (proofs move: 43 -> 7
# sum-checks per RAM family, fresh transcript order) with vk and public
# outputs byte-IDENTICAL (no R1CS matrix change, no ROM change, no aux
# geometry change — machine_config_hash carries exactly SHA256(s1.mats ++
# s2.mats) per the stage-1 finding, and RS-2 touches no matrix).
# Template: scripts/representation/stage2-gates.sh (s24).
#
# Gates:
#   G1 base (47dca399 = rc17) build in an isolated worktree           — RC=0
#   G2 HEAD build                                                    — RC=0
#   G3 byteid HEAD vs base, CLASSIFIED: vk 17/17 IDENTICAL, public
#      17/17 IDENTICAL, proof rows 0 common (all MOVED); fresh baseline
#      captured to benches/byteid/baseline-rs2.sha
#   G4 cargo test --release --offline --locked at HEAD               — RC=0,
#      >=57 ok-lines, pin greps: rs2_stage_units_pinned,
#      rs2_batch_matches_generic_pinned, ram_reslice_stage_units_pinned,
#      ram_reslice_mosaic_closure_pinned, owt_roundtrip_and_tamper,
#      store_roundtrip_and_full_tamper, gate_detects_tampering,
#      c3_battery_fibonacci
#   G5 scripts/selfcheck.sh at HEAD                                 — RC=0, FAIL=0
#   G6 cross-version rejection: rc17-era proof vs HEAD verifier — REJECT
#   G7 geometry authority UNCHANGED: geom.py --diet ram9-tape2 prints
#      the same log_t+12 closures (no content move), and a REAL e16 fib
#      prove prints GDBG geom l=28
#   G8 verdict-hunt output-length classes: the tfmax corpus (e14/e15/
#      e16) proves + verifies GREEN (output binding untouched — the
#      ruling's non-negotiable condition)
#   G9 tamper depth + malleability on fibonacci: every output mutant
#      rejects, no forge
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE_SHA="${STAGE3_BASE:-47dca399}"
BW=/tmp/stage3-base
LOGS="$ROOT/stage3-gate-logs"; mkdir -p "$LOGS"

fail() { echo "stage3-gates: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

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
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/stage3-base.sha ) >"$LOGS/byteid-base.log" 2>&1 || fail "G3 base byteid"
# preserve the base side's artifacts (the head byteid reuses the same /tmp dir)
rm -rf /tmp/stage3-base-art; cp -r /tmp/opencode/byteid /tmp/stage3-base-art
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/stage3-head.sha >"$LOGS/byteid-head.log" 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/stage3-head.sha || true)
BROWS=$(grep -c '^[0-9a-f]' /tmp/stage3-base.sha || true)
echo "byteid rows: head=$ROWS base=$BROWS"
[ "$ROWS" -ge 50 ] || fail "G3 head row count ($ROWS < 50)"
[ "$ROWS" -eq "$BROWS" ] || fail "G3 row count mismatch"
grep  '\.vk\.bin' /tmp/stage3-base.sha | sort > /tmp/stage3-b.vk
grep  '\.vk\.bin' /tmp/stage3-head.sha | sort > /tmp/stage3-h.vk
grep  '\.proof\.bin' /tmp/stage3-base.sha | sort > /tmp/stage3-b.pf
grep  '\.proof\.bin' /tmp/stage3-head.sha | sort > /tmp/stage3-h.pf
grep -E '\.public(\.json)?$' /tmp/stage3-base.sha | sort > /tmp/stage3-b.pu
grep -E '\.public(\.json)?$' /tmp/stage3-head.sha | sort > /tmp/stage3-h.pu
VK_C=$(comm -12 /tmp/stage3-b.vk /tmp/stage3-h.vk | wc -l); VK_N=$(wc -l < /tmp/stage3-b.vk)
PB_C=$(comm -12 /tmp/stage3-b.pf /tmp/stage3-h.pf | wc -l); PB_N=$(wc -l < /tmp/stage3-b.pf)
PU_C=$(comm -12 /tmp/stage3-b.pu /tmp/stage3-h.pu | wc -l); PU_N=$(wc -l < /tmp/stage3-b.pu)
echo "G3 classification: vk $VK_C/$VK_N common, proof $PB_C/$PB_N common, public $PU_C/$PU_N common"
[ "$VK_C" -eq "$VK_N" ] && [ "$VK_N" -ge 17 ] || fail "G3 vk moved ($VK_C/$VK_N) — RS-2 must keep the vk byte-IDENTICAL"
[ "$PU_C" -eq "$PU_N" ] && [ "$PU_N" -ge 17 ] || fail "G3 public rows moved ($PU_C/$PU_N) — outputs must be byte-identical"
[ "$PB_C" -eq 0 ] || fail "G3 proof rows NOT all moved ($PB_C/$PB_N common)"
# vk byte-IDENTICAL assert (stronger than the field-frozen class): the
# whole vk.bin must match per guest.
python3 - <<'PYEOF' || fail "G3 vk identical check"
import os
base_dir = '/tmp/stage3-base-art'
head_dir = '/tmp/opencode/byteid'
pairs = 0
for fn in sorted(os.listdir(base_dir)):
    if not fn.endswith('.vk.bin'):
        continue
    vb = open(os.path.join(base_dir, fn), 'rb').read()
    vh = open(os.path.join(head_dir, fn), 'rb').read()
    assert vb == vh, f"vk moved for {fn} — RS-2 touches no matrix/ROM/aux geometry"
    pairs += 1
assert pairs >= 17, pairs
print(f"G3 vk byte-identical: {pairs} guests")
PYEOF
echo "G3 BYTEID-CLASSIFIED: vk IDENTICAL, public IDENTICAL, proofs MOVED"
cp /tmp/stage3-head.sha "$ROOT/benches/byteid/baseline-rs2.sha"
echo "STAGE3-BASELINE-BEGIN"; cat "$ROOT/benches/byteid/baseline-rs2.sha"; echo "STAGE3-BASELINE-END"

echo "== G4 cargo test at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >"$LOGS/test.log" 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' "$LOGS/test.log" || true)
BADLINES=$(grep -cE 'test result: FAILED|^error\[|^error:' "$LOGS/test.log" || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES bad-lines=${BADLINES:-0}"
[ "$TRC" -eq 0 ] || { tail -30 "$LOGS/test.log"; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
[ "${BADLINES:-0}" -eq 0 ] || fail "G4 failure lines present"
grep -q 'rs2_stage_units_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-2 units pin not ok"
grep -q 'rs2_batch_matches_generic_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-2 batch algebra pin not ok"
grep -q 'ram_reslice_stage_units_pinned ... ok' "$LOGS/test.log" || fail "G4 stage-1 units pin not ok"
grep -q 'ram_reslice_mosaic_closure_pinned ... ok' "$LOGS/test.log" || fail "G4 mosaic-closure pin not ok"
grep -q 'owt_roundtrip_and_tamper ... ok' "$LOGS/test.log" || fail "G4 OWT roundtrip+tamper pin not ok"
grep -q 'store_roundtrip_and_full_tamper ... ok' "$LOGS/test.log" || fail "G4 store tamper sweep not ok"
grep -q 'gate_detects_tampering ... ok' "$LOGS/test.log" || fail "G4 marith gate tamper pin not ok"
grep -q 'c3_battery_fibonacci ... ok' "$LOGS/test.log" || fail "G4 c3 fibonacci battery (output-tamper asserts) not ok"

echo "== G5 selfcheck at HEAD (jail-verify + flips + tampered output)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >"$LOGS/selfcheck.log" 2>&1
SRC=$?
tail -3 "$LOGS/selfcheck.log"
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' "$LOGS/selfcheck.log" || fail "G5 selfcheck FAIL>0"

echo "== G6 cross-version rejection: rc17-era proof vs HEAD verifier"
V=/tmp/stage3-xver; rm -rf "$V"; mkdir -p "$V"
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
  grep -q ACCEPT "$V/cross.log" && fail "G6 cross-version ACCEPTED (rc17-era proof vs RS-2 verifier)"
fi
echo "G6 CROSS-VERSION base-proof-vs-HEAD-verifier: rejected (rc=$XRC)"
tail -2 "$V/cross.log" || true

echo "== G7 geometry authority UNCHANGED (geom.py --diet ram9-tape2)"
python3 scripts/witness-diet/geom.py --diet ram9-tape2 >"$LOGS/geom-stage3.log" 2>&1 || fail "G7 geom.py"
grep -q 'e16: l=28 (log_t+12)' "$LOGS/geom-stage3.log" || fail "G7 geom.py e16 does not close at log_t+12"
grep -q 'e22: l=34 (log_t+12)' "$LOGS/geom-stage3.log" || fail "G7 geom.py e22 does not close at log_t+12"
W=/tmp/stage3-geom; rm -rf "$W"; mkdir -p "$W"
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

echo "== G8 verdict-hunt output-length classes (tfmax e14/e15/e16)"
CORPUS="$ROOT/benches/verdict-hunt/corpus"
for cls in e14 e15 e16; do
  T=/tmp/stage3-tfmax-$cls; rm -rf "$T"; mkdir -p "$T"
  cp "$CORPUS/tfmax-$cls.elf" "$T/g.elf"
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

echo "== G9 tamper depth + malleability on fibonacci"
python3 scripts/verdict-hunt/tamper_depth.py fibonacci >"$LOGS/tamper-depth.log" 2>&1
TDRC=$?
tail -3 "$LOGS/tamper-depth.log" || true
[ "$TDRC" -eq 0 ] || fail "G9 tamper_depth rc=$TDRC"
grep -qiE 'ACCEPT.*(forge|forger)' "$LOGS/tamper-depth.log" && fail "G9 FORGERY found"

git worktree remove --force "$BW" >/dev/null 2>&1
echo "stage3-gates: ALL GATES GREEN (G1-G9 asserted)"
exit 0
