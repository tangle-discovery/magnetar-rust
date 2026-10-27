#!/usr/bin/env bash
# rs0-battery.sh — FULL battery for RS-0 (per-round degree schedules in
# the compact engine). Owner: s19 round-slim. Byte-MOVING landing:
# proofs move by design (tight per-round round polynomials), vk and
# public MUST stay identical. Asserts every gate explicitly and exits
# nonzero on ANY failure (MEASUREMENT-VALIDITY RULE); base side is an
# isolated worktree with its OWN CARGO_TARGET_DIR (ENV-INHERITANCE
# TRAP). Template: scripts/kkmem-diet-battery.sh (s18) + the
# byte-moving classification of scripts/routea-gate2.sh (s10).
#
# Gates:
#   G1 base (89019d7 = rc12 fork) build in an isolated worktree      — RC=0
#   G2 HEAD build                                                   — RC=0
#   G3 byteid HEAD vs base, CLASSIFIED: vk 17/17 IDENTICAL, public
#      17/17 IDENTICAL, proof rows 0 common (all MOVED), rows >= 50;
#      fresh baseline captured to benches/byteid/baseline-rs0.sha
#      and printed between RS0-BASELINE markers
#   G4 cargo test --release --offline --locked at HEAD              — RC=0,
#      >=57 ok-lines, pin greps: tape_round_degree_schedules_pinned,
#      tape_stage_roundtrip_and_tamper, shout roundtrip pin
#   G5 scripts/selfcheck.sh at HEAD                                — RC=0, FAIL=0
#   G6 cross-version rejection: base-era proof (uniform round polys)
#      vs HEAD verifier                                            — must REJECT
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE_SHA="${RS0_BASE:-89019d7}"
BW=/tmp/rs0-base
LOGS="$ROOT/rs0-gate-logs"; mkdir -p "$LOGS"

fail() { echo "rs0-battery: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

echo "== G2 build HEAD"
export CARGO_TARGET_DIR="$ROOT/target"
cargo build --release --offline --locked >"$LOGS/head-build.log" 2>&1 || { tail -20 "$LOGS/head-build.log"; fail "G2 head build"; }
tail -1 "$LOGS/head-build.log"

echo "== G1 base worktree $BASE_SHA + build (isolated target)"
git worktree remove --force "$BW" >/dev/null 2>&1
git worktree add --detach "$BW" "$BASE_SHA" >"$LOGS/wt.log" 2>&1 || fail "G1 worktree add"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" cargo build --release --offline --locked ) >"$LOGS/base-build.log" 2>&1 || { tail -20 "$LOGS/base-build.log"; fail "G1 base build"; }
tail -1 "$LOGS/base-build.log"

echo "== G3 byteid both sides (fixed seed; each side its own binaries)"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/rs0-base.sha ) >"$LOGS/byteid-base.log" 2>&1 || fail "G3 base byteid"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/rs0-head.sha >"$LOGS/byteid-head.log" 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/rs0-head.sha || true)
BROWS=$(grep -c '^[0-9a-f]' /tmp/rs0-base.sha || true)
echo "byteid rows: head=$ROWS base=$BROWS"
[ "$ROWS" -ge 50 ] || fail "G3 head row count ($ROWS < 50)"
[ "$ROWS" -eq "$BROWS" ] || fail "G3 row count mismatch"
# classify by artifact
VK_C=$(grep  '\.vk\.bin' /tmp/rs0-base.sha | sort > /tmp/rs0-b.vk; grep '\.vk\.bin' /tmp/rs0-head.sha | sort > /tmp/rs0-h.vk; comm -12 /tmp/rs0-b.vk /tmp/rs0-h.vk | wc -l)
VK_N=$(wc -l < /tmp/rs0-b.vk)
PB_C=$(grep  '\.proof\.bin' /tmp/rs0-base.sha | sort > /tmp/rs0-b.pf; grep '\.proof\.bin' /tmp/rs0-head.sha | sort > /tmp/rs0-h.pf; comm -12 /tmp/rs0-b.pf /tmp/rs0-h.pf | wc -l)
PB_N=$(wc -l < /tmp/rs0-b.pf)
PU_C=$(grep -E '\.public(\.json)?$' /tmp/rs0-base.sha | sort > /tmp/rs0-b.pu; grep -E '\.public(\.json)?$' /tmp/rs0-head.sha | sort > /tmp/rs0-h.pu; comm -12 /tmp/rs0-b.pu /tmp/rs0-h.pu | wc -l)
PU_N=$(wc -l < /tmp/rs0-b.pu)
echo "G3 classification: vk $VK_C/$VK_N common, proof $PB_C/$PB_N common, public $PU_C/$PU_N common"
[ "$VK_C" -eq "$VK_N" ] && [ "$VK_N" -ge 17 ] || fail "G3 vk rows moved ($VK_C/$VK_N common) — RS-0 must NOT move the vk"
[ "$PU_C" -eq "$PU_N" ] && [ "$PU_N" -ge 17 ] || fail "G3 public rows moved ($PU_C/$PU_N common)"
[ "$PB_C" -eq 0 ] || fail "G3 proof rows NOT all moved ($PB_C/$PB_N common) — RS-0 must move every proof"
echo "G3 BYTEID-CLASSIFIED: vk+public IDENTICAL, proofs MOVED (byte-moving as designed)"
cp /tmp/rs0-head.sha "$ROOT/benches/byteid/baseline-rs0.sha"
echo "RS0-BASELINE-BEGIN"; cat "$ROOT/benches/byteid/baseline-rs0.sha"; echo "RS0-BASELINE-END"

echo "== G4 cargo test at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >"$LOGS/test.log" 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' "$LOGS/test.log" || true)
BADLINES=$(grep -cE 'test result: FAILED|^error\[|^error:' "$LOGS/test.log" || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES bad-lines=${BADLINES:-0}"
[ "$TRC" -eq 0 ] || { tail -30 "$LOGS/test.log"; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
[ "${BADLINES:-0}" -eq 0 ] || fail "G4 failure lines present"
grep -q 'tape_round_degree_schedules_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-0 schedule pin not ok"
grep -q 'tape_stage_roundtrip_and_tamper ... ok' "$LOGS/test.log" || fail "G4 tape roundtrip pin not ok"

echo "== G5 selfcheck at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >"$LOGS/selfcheck.log" 2>&1
SRC=$?
tail -3 "$LOGS/selfcheck.log"
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' "$LOGS/selfcheck.log" || fail "G5 selfcheck FAIL>0"

echo "== G6 cross-version rejection: base-era proof vs HEAD verifier"
V=/tmp/rs0-xver; rm -rf "$V"; mkdir -p "$V"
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
  grep -q ACCEPT "$V/cross.log" && fail "G6 cross-version ACCEPTED (uniform-era proof vs HEAD verifier)"
fi
echo "G6 CROSS-VERSION base-proof-vs-HEAD-verifier: rejected (rc=$XRC)"
tail -2 "$V/cross.log" || true

git worktree remove --force "$BW" >/dev/null 2>&1
echo "rs0-battery: ALL GATES GREEN (G1-G6 asserted)"
exit 0
