#!/usr/bin/env bash
# rs3-gates.sh — FULL battery for RS-3 (the H1+H2+H4 shout-instance
# merge; one same-cube sum-check, alpha2/alpha4 batch arms, char-2
# H1 middle-product drop). Owner: s21 rs3-merge. Byte-MOVING landing:
# proofs move by design (fresh transcript order + 4 SCs not 6), vk and
# public MUST stay identical. Asserts every gate explicitly and exits
# nonzero on ANY failure (MEASUREMENT-VALIDITY RULE); base side is an
# isolated worktree with its OWN CARGO_TARGET_DIR (ENV-INHERITANCE
# TRAP). Template: scripts/round-slim/rs0-battery.sh (s19).
#
# Gates:
#   G1 base (c646ca0a = rc14 fork) build in an isolated worktree     — RC=0
#   G2 HEAD build                                                   — RC=0
#   G3 byteid HEAD vs base, CLASSIFIED: vk 17/17 IDENTICAL, public
#      17/17 IDENTICAL, proof rows 0 common (all MOVED), rows >= 50;
#      fresh baseline captured to benches/byteid/baseline-rs3.sha
#      and printed between RS3-BASELINE markers
#   G4 cargo test --release --offline --locked at HEAD              — RC=0,
#      >=57 ok-lines, pin greps: shout_round_degree_schedules_pinned,
#      h1_char2_cancellation_pinned, shout_stage_roundtrip_and_tamper
#   G5 scripts/selfcheck.sh at HEAD                                — RC=0, FAIL=0
#   G6 cross-version rejection: base-era proof (6-scout shout wire)
#      vs HEAD verifier                                            — must REJECT
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE_SHA="${RS3_BASE:-c646ca0a}"
BW=/tmp/rs3-base
LOGS="$ROOT/rs3-gate-logs"; mkdir -p "$LOGS"

fail() { echo "rs3-gates: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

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
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/rs3-base.sha ) >"$LOGS/byteid-base.log" 2>&1 || fail "G3 base byteid"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/rs3-head.sha >"$LOGS/byteid-head.log" 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/rs3-head.sha || true)
BROWS=$(grep -c '^[0-9a-f]' /tmp/rs3-base.sha || true)
echo "byteid rows: head=$ROWS base=$BROWS"
[ "$ROWS" -ge 50 ] || fail "G3 head row count ($ROWS < 50)"
[ "$ROWS" -eq "$BROWS" ] || fail "G3 row count mismatch"
# classify by artifact
VK_C=$(grep  '\.vk\.bin' /tmp/rs3-base.sha | sort > /tmp/rs3-b.vk; grep '\.vk\.bin' /tmp/rs3-head.sha | sort > /tmp/rs3-h.vk; comm -12 /tmp/rs3-b.vk /tmp/rs3-h.vk | wc -l)
VK_N=$(wc -l < /tmp/rs3-b.vk)
PB_C=$(grep  '\.proof\.bin' /tmp/rs3-base.sha | sort > /tmp/rs3-b.pf; grep '\.proof\.bin' /tmp/rs3-head.sha | sort > /tmp/rs3-h.pf; comm -12 /tmp/rs3-b.pf /tmp/rs3-h.pf | wc -l)
PB_N=$(wc -l < /tmp/rs3-b.pf)
PU_C=$(grep -E '\.public(\.json)?$' /tmp/rs3-base.sha | sort > /tmp/rs3-b.pu; grep -E '\.public(\.json)?$' /tmp/rs3-head.sha | sort > /tmp/rs3-h.pu; comm -12 /tmp/rs3-b.pu /tmp/rs3-h.pu | wc -l)
PU_N=$(wc -l < /tmp/rs3-b.pu)
echo "G3 classification: vk $VK_C/$VK_N common, proof $PB_C/$PB_N common, public $PU_C/$PU_N common"
[ "$VK_C" -eq "$VK_N" ] && [ "$VK_N" -ge 17 ] || fail "G3 vk rows moved ($VK_C/$VK_N common) — RS-3 must NOT move the vk"
[ "$PU_C" -eq "$PU_N" ] && [ "$PU_N" -ge 17 ] || fail "G3 public rows moved ($PU_C/$PU_N common)"
[ "$PB_C" -eq 0 ] || fail "G3 proof rows NOT all moved ($PB_C/$PB_N common) — RS-3 must move every proof"
echo "G3 BYTEID-CLASSIFIED: vk+public IDENTICAL, proofs MOVED (byte-moving as designed)"
cp /tmp/rs3-head.sha "$ROOT/benches/byteid/baseline-rs3.sha"
echo "RS3-BASELINE-BEGIN"; cat "$ROOT/benches/byteid/baseline-rs3.sha"; echo "RS3-BASELINE-END"

echo "== G4 cargo test at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >"$LOGS/test.log" 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' "$LOGS/test.log" || true)
BADLINES=$(grep -cE 'test result: FAILED|^error\[|^error:' "$LOGS/test.log" || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES bad-lines=${BADLINES:-0}"
[ "$TRC" -eq 0 ] || { tail -30 "$LOGS/test.log"; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
[ "${BADLINES:-0}" -eq 0 ] || fail "G4 failure lines present"
grep -q 'shout_round_degree_schedules_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-3 shout schedule pin not ok"
grep -q 'h1_char2_cancellation_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-3 char-2 cancellation pin not ok"
grep -q 'shout_stage_roundtrip_and_tamper ... ok' "$LOGS/test.log" || fail "G4 shout roundtrip pin not ok"
grep -q 'pubtab_shapes_match_materialized ... ok' "$LOGS/test.log" || fail "G4 pubtab shapes pin not ok"

echo "== G5 selfcheck at HEAD"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >"$LOGS/selfcheck.log" 2>&1
SRC=$?
tail -3 "$LOGS/selfcheck.log"
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' "$LOGS/selfcheck.log" || fail "G5 selfcheck FAIL>0"

echo "== G6 cross-version rejection: base-era proof vs HEAD verifier"
V=/tmp/rs3-xver; rm -rf "$V"; mkdir -p "$V"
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
  grep -q ACCEPT "$V/cross.log" && fail "G6 cross-version ACCEPTED (base-era proof vs HEAD verifier)"
fi
echo "G6 CROSS-VERSION base-proof-vs-HEAD-verifier: rejected (rc=$XRC)"
tail -2 "$V/cross.log" || true

git worktree remove --force "$BW" >/dev/null 2>&1
echo "rs3-gates: ALL GATES GREEN (G1-G6 asserted)"
exit 0
