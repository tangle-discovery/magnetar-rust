#!/usr/bin/env bash
# kkmem-diet-battery.sh — FULL battery for the keccak-memory diets
# (DIET#17 class-bar budget @ 2809328 + DIET#18 store-xfold half-lazy
# @ 3d4141f/84e6d40). Owner: s18 keccak-diet. Asserts every gate
# explicitly and exits nonzero on ANY failure (MEASUREMENT-VALIDITY
# RULE); base side is an isolated worktree with its OWN
# CARGO_TARGET_DIR (ENV-INHERITANCE TRAP: byteid.sh resolves BIN from
# the env). Template: scripts/diet16v2-battery.sh (s14).
#
# Gates:
#   G1 base (363f9a5 = pre-diet base + env-gated marks) build in an
#      isolated worktree                                        — RC=0
#   G2 HEAD (diets) build                                       — RC=0
#   G3 byteid HEAD vs base, byte-IDENTICAL                      — cmp equal, rows>=50
#   G4 cargo test --release --offline --locked at HEAD           — RC=0, >=57 ok-lines
#        (includes the DIET#18 pin
#         store_xfold_half_lazy_matches_materialized and the
#         DIET#17 default-policy pin in wave_width_byte_identical)
#   G5 scripts/selfcheck.sh at HEAD                             — RC=0, PASS=14, FAIL=0
# Disclosure (not width-gated): G6 stage marks from an e18 fib HEAD
# prove (geometry unchanged at current rungs is EXPECTED; byte
# identity is the soundness gate) incl. the store-xfold marks.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BASE_SHA=363f9a5
BW=/tmp/kkmem-base

fail() { echo "kkmem-diet-battery: FAIL at $1"; git worktree remove --force "$BW" >/dev/null 2>&1; exit 1; }

echo "== G2 build HEAD (DIET#17+#18)"
export CARGO_TARGET_DIR="$ROOT/target"
cargo build --release --offline --locked >/tmp/kkmem-head-build.log 2>&1 || fail "G2 head build"
tail -1 /tmp/kkmem-head-build.log

echo "== G1 base worktree $BASE_SHA + build (isolated target)"
git worktree remove --force "$BW" >/dev/null 2>&1
git worktree add "$BW" "$BASE_SHA" >/tmp/kkmem-wt.log 2>&1 || fail "G1 worktree add"
( cd "$BW" && CARGO_TARGET_DIR="$BW/target" cargo build --release --offline --locked ) >/tmp/kkmem-base-build.log 2>&1 || fail "G1 base build"
tail -1 /tmp/kkmem-base-build.log

echo "== G3 byteid both sides (fixed seed; each side its own binaries)"
( cd "$BW" && CARGO_TARGET_DIR="$BW/target" bash scripts/byteid.sh /tmp/kkmem-base.sha ) >/tmp/kkmem-byteid-base.log 2>&1 || fail "G3 base byteid"
CARGO_TARGET_DIR="$ROOT/target" bash scripts/byteid.sh /tmp/kkmem-head.sha >/tmp/kkmem-byteid-head.log 2>&1 || fail "G3 head byteid"
ROWS=$(grep -c '^[0-9a-f]' /tmp/kkmem-head.sha || true)
echo "byteid rows: $ROWS"
[ "$ROWS" -ge 50 ] || fail "G3 row count ($ROWS < 50)"
if cmp -s /tmp/kkmem-base.sha /tmp/kkmem-head.sha; then
  echo "G3 BYTEID_IDENTICAL vs $BASE_SHA"
else
  echo "G3 BYTEID_DIFFERS:"; diff /tmp/kkmem-base.sha /tmp/kkmem-head.sha | head -10
  fail "G3 byte identity (memory-only diets must be byte-identical)"
fi

echo "== G4 cargo test at HEAD"
CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >/tmp/kkmem-test.log 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' /tmp/kkmem-test.log || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES"
[ "$TRC" -eq 0 ] || { tail -20 /tmp/kkmem-test.log; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
grep -q 'store_xfold_half_lazy_matches_materialized ... ok' /tmp/kkmem-test.log || fail "G4 DIET#18 pin not ok"
grep -q 'wave_width_byte_identical ... ok' /tmp/kkmem-test.log || fail "G4 DIET#17 pin not ok"

echo "== G5 selfcheck at HEAD"
CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >/tmp/kkmem-selfcheck.log 2>&1
SRC=$?
tail -3 /tmp/kkmem-selfcheck.log
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' /tmp/kkmem-selfcheck.log || fail "G5 selfcheck FAIL>0"

echo "== G6 disclosure: e18 fib HEAD prove stage marks (geometry MAY change; identity gated in G3)"
W=/tmp/kkmem-e18; mkdir -p "$W"
printf '%s' 9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4 > "$W/seed.hex"
python3 -c "open('$W/seed.bin','wb').write(bytes.fromhex(open('$W/seed.hex').read()))"
CARGO_TARGET_DIR="$ROOT/target" "$ROOT/target/release/magnetar-preprocess" --program guests/scale/bin/fibonacci-scale.e18.elf --vk "$W/vk.bin" >/dev/null 2>&1 || fail "G6 preprocess"
CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_TIMING=1 MAGNETAR_RSS=1 python3 "$ROOT/scripts/peak_rss.py" \
  "$ROOT/target/release/magnetar-prove" --program guests/scale/bin/fibonacci-scale.e18.elf \
  --input "$W/seed.bin" --cycles 262144 --proof "$W/proof.bin" --public "$W/public.json" 2>&1 \
  | grep -aE 'wave-geom|st:xfold|st:u-rounds|enc:stream|PEAK_RSS_BYTES|WALL_MS|^EXIT' | tail -12

git worktree remove --force "$BW" >/dev/null 2>&1
echo "kkmem-diet-battery: ALL GATES GREEN (G1-G5 asserted, G6 disclosed)"
exit 0
