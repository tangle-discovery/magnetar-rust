#!/usr/bin/env bash
# diet16v2-battery.sh — FULL battery for DIET#16v2 (memory-only rebase of
# e6ad38e onto rc5 d8fce12). Owner: prove-breadth (s14). Asserts every gate
# explicitly and exits nonzero on ANY failure (MEASUREMENT-VALIDITY RULE);
# base side is an isolated worktree with its OWN CARGO_TARGET_DIR
# (ENV-INHERITANCE TRAP: byteid.sh resolves BIN from the env).
#
# Gates:
#   G1 base (d8fce12) build in isolated worktree      — RC=0
#   G2 HEAD (DIET#16v2) build                          — RC=0
#   G3 byteid HEAD vs base, byte-IDENTICAL             — cmp equal, rows>=50
#   G4 cargo test --release --offline --locked at HEAD — RC=0, >=56 ok-lines
#   G5 scripts/selfcheck.sh at HEAD                    — RC=0, 14/14 PASS, 0 FAIL
# Disclosure (not width-gated): G6 wave-geom lines from an e18 HEAD prove
# (geometry is EXPECTED to widen; byte identity is the soundness gate).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BASE_SHA=d8fce12
BW=/tmp/d16v2-base

fail() { echo "diet16v2-battery: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

echo "== G2 build HEAD (DIET#16v2)"
export CARGO_TARGET_DIR="$ROOT/target"
cargo build --release --offline --locked >/tmp/d16v2-head-build.log 2>&1 || fail "G2 head build"
tail -1 /tmp/d16v2-head-build.log

echo "== G1 base worktree $BASE_SHA + build (isolated target)"
git worktree remove --force "$BW" >/dev/null 2>&1
git worktree add "$BW" "$BASE_SHA" >/tmp/d16v2-wt.log 2>&1 || fail "G1 worktree add"
( cd "$BW" && CARGO_TARGET_DIR="$BW/target" cargo build --release --offline --locked ) >/tmp/d16v2-base-build.log 2>&1 || fail "G1 base build"
tail -1 /tmp/d16v2-base-build.log

echo "== G3 byteid both sides (fixed seed; each side its own binaries)"
( cd "$BW" && CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/d16v2-base.sha ) >/tmp/d16v2-byteid-base.log 2>&1 || fail "G3 base byteid"
CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/d16v2-head.sha >/tmp/d16v2-byteid-head.log 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/d16v2-head.sha || true)
echo "byteid rows: $ROWS"
[ "$ROWS" -ge 50 ] || fail "G3 row count ($ROWS < 50)"
if cmp -s /tmp/d16v2-base.sha /tmp/d16v2-head.sha; then
  echo "G3 BYTEID_IDENTICAL vs $BASE_SHA"
else
  echo "G3 BYTEID_DIFFERS:"; diff /tmp/d16v2-base.sha /tmp/d16v2-head.sha | head -10
  fail "G3 byte identity (memory-only change must be byte-identical)"
fi

echo "== G4 cargo test at HEAD"
CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >/tmp/d16v2-test.log 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' /tmp/d16v2-test.log || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES"
[ "$TRC" -eq 0 ] || { tail -20 /tmp/d16v2-test.log; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 56 ] || fail "G4 ok-lines ($OKLINES < 56)"

echo "== G5 selfcheck at HEAD"
CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >/tmp/d16v2-selfcheck.log 2>&1
SRC=$?
tail -3 /tmp/d16v2-selfcheck.log
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -q 'FAIL 0' /tmp/d16v2-selfcheck.log || fail "G5 selfcheck FAIL>0"

echo "== G6 disclosure: e18 HEAD prove wave-geom (width MAY change; identity is gated in G3)"
W=/tmp/d16v2-e18; mkdir -p "$W"
printf '%s' 9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4 > "$W/seed.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/seed.hex').read()))"
CARGO_TARGET_DIR="$ROOT/target" "$ROOT/target/release/magnetar-preprocess" --program guests/scale/bin/fibonacci-scale.e18.elf --vk "$W/vk.bin" >/dev/null 2>&1 || fail "G6 preprocess"
CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_TIMING=1 MAGNETAR_RSS=1 python3 "$ROOT/scripts/peak_rss.py" \
  "$ROOT/target/release/magnetar-prove" --program guests/scale/bin/fibonacci-scale.e18.elf \
  --input "$W/seed.bin" --cycles 262144 --proof "$W/proof.bin" --public "$W/public.json" 2>&1 \
  | grep -aE 'wave-geom|enc:stream|PEAK_RSS_BYTES|WALL_MS|^EXIT' | tail -8

git worktree remove --force "$BW" >/dev/null 2>&1
echo "diet16v2-battery: ALL GATES GREEN (G1-G5 asserted, G6 disclosed)"
exit 0
