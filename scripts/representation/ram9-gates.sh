#!/usr/bin/env bash
# ram9-gates.sh — FULL battery for REPRESENTATION STAGE 1 (the TwistRam
# re-slice d=3 -> 9 at a=27; memwire RAM_D, ruling
# review/repr-stage1-signoff.md). Owner: s23 ram-reslice. Byte-MOVING
# landing: proofs move by design (18 one-hot comps x 2^3 instead of 6 x
# 2^9; l steps down at fib-class shapes). vk and public MUST stay
# byte-identical — machine_constraint_hash FLAT is ruling condition (3):
# the s1/s2 matrices never reference aux, and the vk's machine_config_hash
# carries exactly that constraint hash. Asserts every gate explicitly and
# exits nonzero on ANY failure (MEASUREMENT-VALIDITY RULE); base side is
# an isolated worktree with its OWN CARGO_TARGET_DIR (ENV-INHERITANCE
# TRAP). Template: scripts/round-slim/rs3-gates.sh (s21).
#
# Gates:
#   G1 base (0740305 = rc15) build in an isolated worktree          — RC=0
#   G2 HEAD build                                                   — RC=0
#   G3 byteid HEAD vs base, CLASSIFIED: vk 17/17 IDENTICAL (ruling
#      condition 3: machine_constraint_hash FLAT, byte-wise), public
#      17/17 IDENTICAL, proof rows 0 common (all MOVED), rows >= 50;
#      fresh baseline captured to benches/byteid/baseline-ram9.sha
#      and printed between RAM9-BASELINE markers
#   G4 cargo test --release --offline --locked at HEAD              — RC=0,
#      >=57 ok-lines, pin greps: ram_reslice_satisfier_roundtrip_p0,
#      ram_reslice_mosaic_closure_pinned, ram_reslice_stage_units_pinned,
#      ram_roundtrip_and_full_tamper
#   G5 scripts/selfcheck.sh at HEAD                                — RC=0, FAIL=0
#   G6 cross-version rejection: base-era proof (d=3 wire) vs HEAD
#      verifier — must REJECT
#   G7 geometry authority: geom.py --diet ram9 fib rows close at
#      l = log_t+12 (P1), and a REAL e16 fib prove under
#      MAGNETAR_MOSAIC_DEBUG prints GDBG geom l=28 (= log_t+12)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE_SHA="${RAM9_BASE:-0740305}"
BW=/tmp/ram9-base
LOGS="$ROOT/ram9-gate-logs"; mkdir -p "$LOGS"

fail() { echo "ram9-gates: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

echo "== G2 build HEAD"
export CARGO_TARGET_DIR="$ROOT/target"
cargo build --release --offline --locked >"$LOGS/head-build.log" 2>&1 || { tail -20 "$LOGS/head-build.log"; fail "G2 head build"; }
tail -1 "$LOGS/head-build.log"

echo "== G1 base worktree $BASE_SHA + build (isolated target)"
# the gate checkout may be cold and shallow: make sure the base commit
# object exists locally before the worktree add (fetch it if not).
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
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/ram9-base.sha ) >"$LOGS/byteid-base.log" 2>&1 || fail "G3 base byteid"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/ram9-head.sha >"$LOGS/byteid-head.log" 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/ram9-head.sha || true)
BROWS=$(grep -c '^[0-9a-f]' /tmp/ram9-base.sha || true)
echo "byteid rows: head=$ROWS base=$BROWS"
[ "$ROWS" -ge 50 ] || fail "G3 head row count ($ROWS < 50)"
[ "$ROWS" -eq "$BROWS" ] || fail "G3 row count mismatch"
# classify by artifact
VK_C=$(grep  '\.vk\.bin' /tmp/ram9-base.sha | sort > /tmp/ram9-b.vk; grep '\.vk\.bin' /tmp/ram9-head.sha | sort > /tmp/ram9-h.vk; comm -12 /tmp/ram9-b.vk /tmp/ram9-h.vk | wc -l)
VK_N=$(wc -l < /tmp/ram9-b.vk)
PB_C=$(grep  '\.proof\.bin' /tmp/ram9-base.sha | sort > /tmp/ram9-b.pf; grep '\.proof\.bin' /tmp/ram9-head.sha | sort > /tmp/ram9-h.pf; comm -12 /tmp/ram9-b.pf /tmp/ram9-h.pf | wc -l)
PB_N=$(wc -l < /tmp/ram9-b.pf)
PU_C=$(grep  -E '\.public(\.json)?$' /tmp/ram9-base.sha | sort > /tmp/ram9-b.pu; grep -E '\.public(\.json)?$' /tmp/ram9-head.sha | sort > /tmp/ram9-h.pu; comm -12 /tmp/ram9-b.pu /tmp/ram9-h.pu | wc -l)
PU_N=$(wc -l < /tmp/ram9-b.pu)
echo "G3 classification: vk $VK_C/$VK_N common, proof $PB_C/$PB_N common, public $PU_C/$PU_N common"
[ "$VK_C" -eq "$VK_N" ] && [ "$VK_N" -ge 17 ] || fail "G3 vk rows moved ($VK_C/$VK_N common) — stage 1 must NOT move the vk (ruling condition 3: machine_constraint_hash FLAT)"
[ "$PU_C" -eq "$PU_N" ] && [ "$PU_N" -ge 17 ] || fail "G3 public rows moved ($PU_C/$PU_N common)"
[ "$PB_C" -eq 0 ] || fail "G3 proof rows NOT all moved ($PB_C/$PB_N common) — stage 1 must move every proof"
echo "G3 BYTEID-CLASSIFIED: vk+public IDENTICAL, proofs MOVED (byte-moving as designed)"
cp /tmp/ram9-head.sha "$ROOT/benches/byteid/baseline-ram9.sha"
echo "RAM9-BASELINE-BEGIN"; cat "$ROOT/benches/byteid/baseline-ram9.sha"; echo "RAM9-BASELINE-END"

echo "== G4 cargo test at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >"$LOGS/test.log" 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' "$LOGS/test.log" || true)
BADLINES=$(grep -cE 'test result: FAILED|^error\[|^error:' "$LOGS/test.log" || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES bad-lines=${BADLINES:-0}"
[ "$TRC" -eq 0 ] || { tail -30 "$LOGS/test.log"; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
[ "${BADLINES:-0}" -eq 0 ] || fail "G4 failure lines present"
grep -q 'ram_reslice_satisfier_roundtrip_p0 ... ok' "$LOGS/test.log" || fail "G4 P0 satisfier round-trip pin not ok"
grep -q 'ram_reslice_mosaic_closure_pinned ... ok' "$LOGS/test.log" || fail "G4 P1 mosaic-closure pin not ok"
grep -q 'ram_reslice_stage_units_pinned ... ok' "$LOGS/test.log" || fail "G4 stage-units pin not ok"
grep -q 'ram_roundtrip_and_full_tamper ... ok' "$LOGS/test.log" || fail "G4 wired-d tamper sweep not ok"

echo "== G5 selfcheck at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >"$LOGS/selfcheck.log" 2>&1
SRC=$?
tail -3 "$LOGS/selfcheck.log"
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' "$LOGS/selfcheck.log" || fail "G5 selfcheck FAIL>0"

echo "== G6 cross-version rejection: base-era proof vs HEAD verifier"
V=/tmp/ram9-xver; rm -rf "$V"; mkdir -p "$V"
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
  grep -q ACCEPT "$V/cross.log" && fail "G6 cross-version ACCEPTED (d=3-era proof vs d=9 verifier)"
fi
echo "G6 CROSS-VERSION base-proof-vs-HEAD-verifier: rejected (rc=$XRC)"
tail -2 "$V/cross.log" || true

echo "== G7 geometry authority (P1): geom.py --diet ram9 + the real prove's GDBG l"
python3 scripts/witness-diet/geom.py --diet ram9 >"$LOGS/geom-ram9.log" 2>&1 || fail "G7 geom.py"
cat "$LOGS/geom-ram9.log"
grep -q 'e16: l=28 (log_t+12)' "$LOGS/geom-ram9.log" || fail "G7 geom.py fib e16 does not close at log_t+12"
grep -q 'e22: l=34 (log_t+12)' "$LOGS/geom-ram9.log" || fail "G7 geom.py fib e22 does not close at log_t+12"
W=/tmp/ram9-geom; rm -rf "$W"; mkdir -p "$W"
cp "$V/seed.bin" "$W/seed.bin"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_MOSAIC_DEBUG=1 MAGNETAR_THREADS=6 \
  "$ROOT/target/release/magnetar-prove" --program guests/scale/bin/fibonacci-scale.e16.elf \
  --input "$W/seed.bin" --cycles 65536 --proof "$W/proof.bin" --public "$W/public.json" \
  >"$W/prove.log" 2>&1 || fail "G7 e16 prove"
grep -a 'GDBG geom' "$W/prove.log" | tail -2
grep -aq 'GDBG geom l=28 ' "$W/prove.log" || fail "G7 real e16 fib mosaic l != 28 (log_t+12)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
  "$ROOT/target/release/magnetar-verify" --vk "$W/vk.bin" --cycles 65536 \
  --proof "$W/proof.bin" --public "$W/public.json" >>"$W/prove.log" 2>&1 || { echo "G7 NOTE: verify needs per-guest vk (generating)"; \
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" "$ROOT/target/release/magnetar-preprocess" --program guests/scale/bin/fibonacci-scale.e16.elf --vk "$W/vk.bin" >/dev/null 2>&1; \
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
  "$ROOT/target/release/magnetar-verify" --vk "$W/vk.bin" --cycles 65536 \
  --proof "$W/proof.bin" --public "$W/public.json" >>"$W/prove.log" 2>&1 || fail "G7 e16 verify"; }

git worktree remove --force "$BW" >/dev/null 2>&1
echo "ram9-gates: ALL GATES GREEN (G1-G7 asserted)"
exit 0
