#!/usr/bin/env bash
# stage3-gates.sh — FULL battery for the STAGE-3 rungs on top of rc20:
# RUNG 1 the OHF fetch re-slice (AUX_OHF=109 -> d_f=3 comp tables 160+i,
# derivation 09-stage3-ohf-derivation, re-derived vs rc20) and RUNG 2
# RS-2 the twist-family alpha-batch (07-stage3-plan section 1, the parked
# WIP 00e3860 re-derived vs the rc19 shadow stage).
#
# CLASSIFICATION (rung 1): vk BYTE-IDENTICAL (machine_constraint_hash sees
# neither the aux list nor log_t; a_rom and the mats move NOT); public
# outputs BYTE-IDENTICAL; proofs MOVE (H124 reshaped: 6 -> 10 products,
# 18 -> 38 factor finals, u-round degree 3 -> 5).
# CLASSIFICATION (rung 2, when STAGE3_RS2=1): vk BYTE-IDENTICAL (no R1CS
# matrix change); public outputs BYTE-IDENTICAL; proofs MOVE (the twist
# family reshaped: 43+22 SCs -> 7+7 walks).
#
# PERMANENT GATES: G10 chaos, G11 flag sweep, G12 window-overlap, G13
# high-data, G14 randomized fuzz (all five, every battery).
set -u
# RS-2 pins are asserted only when the RS-2 landing is present
# (STAGE3_RS2=1): the OHF-only rung skips them.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE_SHA="${STAGE3_BASE:-9c8965e5}"
RS2="${STAGE3_RS2:-0}"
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
PB_C=$(comm -12 /tmp/stage3-b.pf /tmp/stage3-h.pf | wc -l); PB_N=$(wc -l < /tmp/stage3-b.pf)
PU_C=$(comm -12 /tmp/stage3-b.pu /tmp/stage3-h.pu | wc -l); PU_N=$(wc -l < /tmp/stage3-b.pu)
echo "G3 classification: proof $PB_C/$PB_N common, public $PU_C/$PU_N common"
# vk: BYTE-IDENTICAL everywhere (the re-slice is invisible to the vk:
# machine_constraint_hash sees a_rom + s1/s2 mats only; the verifier
# derives the comp decomposition from vk.log_rows_rom via ohf_chunks).
VKN=0; VKSAME=0; VKBAD=0
while IFS= read -r hrow; do
  hrel=$(echo "$hrow" | awk '{print $3}' | sed 's#^/tmp/opencode/byteid/##')
  bf="/tmp/stage3-base-art/$hrel"
  hf="/tmp/opencode/byteid/$hrel"
  [ -f "$bf" ] && [ -f "$hf" ] || { VKBAD=$((VKBAD+1)); continue; }
  VKN=$((VKN+1))
  if cmp -s "$bf" "$hf"; then VKSAME=$((VKSAME+1)); else VKBAD=$((VKBAD+1)); fi
done < /tmp/stage3-h.vk
echo "G3 vk: $VKSAME/$VKN byte-identical; bad=$VKBAD"
[ "$VKN" -ge 17 ] || fail "G3 vk guests ($VKN < 17)"
[ "$VKBAD" -eq 0 ] || fail "G3 vk moved ANYWHERE (must be byte-identical)"
[ "$VKSAME" -eq "$VKN" ] || fail "G3 vk not byte-identical everywhere"
[ "$PU_C" -eq "$PU_N" ] && [ "$PU_N" -ge 17 ] || fail "G3 public rows moved ($PU_C/$PU_N)"
[ "$PB_C" -lt "$PB_N" ] || fail "G3 proofs did not move (the shout stage reshaped)"
echo "G3 BYTEID-CLASSIFIED: vk byte-IDENTICAL, public IDENTICAL, proofs MOVED"
cp /tmp/stage3-head.sha "$ROOT/benches/byteid/baseline-stage3-ohf.sha"
echo "STAGE3-BASELINE-BEGIN"; cat "$ROOT/benches/byteid/baseline-stage3-ohf.sha"; echo "STAGE3-BASELINE-END"

echo "== G4 cargo test at HEAD (incl. the window-store legality pin)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" cargo test --release --offline --locked >"$LOGS/test.log" 2>&1
TRC=$?
OKLINES=$(grep -c 'test result: ok' "$LOGS/test.log" || true)
BADLINES=$(grep -cE 'test result: FAILED|^error\[|^error:' "$LOGS/test.log" || true)
echo "G4 test rc=$TRC ok-lines=$OKLINES bad-lines=${BADLINES:-0}"
[ "$TRC" -eq 0 ] || { tail -30 "$LOGS/test.log"; fail "G4 cargo test rc=$TRC"; }
[ "$OKLINES" -ge 57 ] || fail "G4 ok-lines ($OKLINES < 57)"
[ "${BADLINES:-0}" -eq 0 ] || fail "G4 failure lines present"
grep -q 'store_into_retired_window_is_legal ... ok' "$LOGS/test.log" || fail "G4 window-store legality pin not ok"
grep -q 'ecall3_same_word_second_emission_reads_placed_bytes ... ok' "$LOGS/test.log" || fail "G4 same-word emission pin not ok"
grep -q 'ram_reslice_mosaic_closure_pinned ... ok' "$LOGS/test.log" || fail "G4 mosaic-closure pin not ok"
grep -q 'shadow_roundtrip_and_tamper ... ok' "$LOGS/test.log" || fail "G4 shadow stage roundtrip+tamper pin not ok"
grep -q 'store_roundtrip_and_full_tamper ... ok' "$LOGS/test.log" || fail "G4 store tamper sweep not ok"
grep -q 'gate_detects_tampering ... ok' "$LOGS/test.log" || fail "G4 marith gate tamper pin not ok"
grep -q 'c3_battery_fibonacci ... ok' "$LOGS/test.log" || fail "G4 c3 fibonacci battery not ok"
grep -q 'ohf_reslice_product_identity_pinned ... ok' "$LOGS/test.log" || fail "G4 OHF product-identity pin not ok"
grep -q 'shout_round_degree_schedules_pinned ... ok' "$LOGS/test.log" || fail "G4 shout schedule pin not ok"
if [ "$RS2" = "1" ]; then
  grep -q 'rs2_stage_units_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-2 units pin not ok"
  grep -q 'rs2_batch_matches_generic_pinned ... ok' "$LOGS/test.log" || fail "G4 RS-2 algebra pin not ok"
fi
# [stage-3 followups] the comp-evaluation identity pin + the shadow
# family's batched-units pin (rerun with STAGE3_RS2=1 asserts both).
grep -q 'comp1h_walk_identity_pinned ... ok' "$LOGS/test.log" || fail "G4 comp1h identity pin not ok"
grep -q 'shadow_family_units_pinned ... ok' "$LOGS/test.log" || fail "G4 shadow family units pin not ok"

echo "== G5 selfcheck at HEAD (jail-verify + flips + tampered output)"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" bash scripts/selfcheck.sh >"$LOGS/selfcheck.log" 2>&1
SRC=$?
tail -3 "$LOGS/selfcheck.log"
[ "$SRC" -eq 0 ] || fail "G5 selfcheck rc=$SRC"
grep -qE 'FAIL=0|FAIL 0' "$LOGS/selfcheck.log" || fail "G5 selfcheck FAIL>0"

echo "== G6 cross-version rejection: rc20-era proof vs HEAD verifier (the H124/twist shape changed)"
V=/tmp/stage3-xver; rm -rf "$V"; mkdir -p "$V"
printf '%s' 9d7f3c1e5a2b8046f1c3d5e7a9b0d2f4 > "$V/seed.hex"
python3 -c "open('$V/seed.bin','wb').write(bytes.fromhex(open('$V/seed.hex').read()))"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
    "$BW/target/release/magnetar-preprocess" --program guests/committed/fibonacci.elf --vk "$V/vk.bin" >/dev/null 2>&1 ) || fail "G6 base preprocess"
( cd "$BW" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$BW/target" \
    "$BW/target/release/magnetar-prove" --program guests/committed/fibonacci.elf \
    --input "$V/seed.bin" --cycles 4096 --proof "$V/proof.bin" --public "$V/public.json" >/dev/null 2>&1 ) || fail "G6 base prove"
if env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
    "$ROOT/target/release/magnetar-verify" --vk "$V/vk.bin" --cycles 4096 \
    --proof "$V/proof.bin" --public "$V/public.json" >/dev/null 2>&1; then
  fail "G6 rc20 proof ACCEPTED at HEAD (must reject: the shout H124 reshaped the transcript)"
fi
echo "G6 CROSS-VERSION base-proof-vs-HEAD-verifier: rejected (rc=1 expected)"

echo "== G7 geom twin + sanity rung (fib e16 prove+verify)"
python3 scripts/witness-diet/geom.py --diet ram9-tape2 >"$LOGS/geom.log" 2>&1 || fail "G7 geom"
grep -q 'e16: l=28 (log_t+12)' "$LOGS/geom.log" || fail "G7 geom e16 l"
grep -q 'e22: l=34 (log_t+12)' "$LOGS/geom.log" || fail "G7 geom e22 l"
# [repr stage 3 threshold revision] the fork lives at a_rom >= 10; below
# it the shape DEGENERATES to the unsliced single table — fib content is
# IDENTICAL to rc20 (3549, not 3497).
grep -q 'all_comp_bits=3549.0/row' "$LOGS/geom.log" || fail "G7 geom content 3549 (a_rom<10 unchanged)"
# the OHF-locked fork collapse: a_rom 11/12/13 ALL at log_t+12
grep -q 'all_comp_bits=3533.0/row' "$LOGS/geom.log" || fail "G7 geom a_rom=11 content 3533"
grep -q 'all_comp_bits=3541.0/row' "$LOGS/geom.log" || fail "G7 geom a_rom=12 content 3541"
grep -q 'all_comp_bits=3557.0/row' "$LOGS/geom.log" || fail "G7 geom a_rom=13 content 3557"
if grep -q 'log_t+1[3-9]' "$LOGS/geom.log"; then fail "G7 geom: a shape still above log_t+12"; fi
W=/tmp/stage3-rung; rm -rf "$W"; mkdir -p "$W"
cp "$V/seed.bin" "$W/seed.bin"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=6 MAGNETAR_MOSAIC_DEBUG=1 \
  "$ROOT/target/release/magnetar-preprocess" --program guests/scale/bin/fibonacci-scale.e16.elf --vk "$W/vk.bin" >/dev/null 2>&1
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=6 MAGNETAR_TIMING=1 MAGNETAR_MOSAIC_DEBUG=1 \
  "$ROOT/target/release/magnetar-prove" --program guests/scale/bin/fibonacci-scale.e16.elf \
  --input "$W/seed.bin" --cycles 65536 --proof "$W/proof.bin" --public "$W/public.json" >"$W/prove.log" 2>&1 || fail "G7 e16 prove"
env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
  "$ROOT/target/release/magnetar-verify" --vk "$W/vk.bin" --cycles 65536 \
  --proof "$W/proof.bin" --public "$W/public.json" >>"$W/prove.log" 2>&1 || fail "G7 e16 verify"
grep -q ACCEPT "$W/prove.log" || fail "G7 e16 not ACCEPTED"
grep -q 'GDBG geom l=28' "$W/prove.log" || fail "G7 engine GDBG l=28 missing"
echo "G7 fib e16: prove+verify ACCEPT, engine l=28 (log_t+12), proof_bytes=$(stat -c%s "$W/proof.bin")"

echo "== G8 verdict-hunt output-length classes (tfmax e14/e15/e16 — the output binding)"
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

echo "== G10 [PERMANENT GATE] the chaos corpus: every prove-class chaos guest proves+verifies and output == model"
BIN="$ROOT/target/release"
SW=/tmp/stage3-chaos; rm -rf "$SW"; mkdir -p "$SW"
printf '%s' 1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2 > "$SW/seed.hex"
python3 -c "open('$SW/seed.bin','wb').write(bytes.fromhex(open('$SW/seed.hex').read()))"
PASS=0; TOTAL=0
while IFS=$'\t' read -r name kind bytes retired modelout note; do
  [ "$name" = "name" ] && continue
  case "$name" in chaos-*) ;; *) continue;; esac
  [ "$kind" = "prove" ] || continue
  TOTAL=$((TOTAL+1))
  elf="$CORPUS/$name.elf"
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=4 \
    "$BIN/magnetar-preprocess" --program "$elf" --vk "$SW/vk.bin" >"$SW/pp.log" 2>&1 || fail "G10 $name preprocess"
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=4 \
    "$BIN/magnetar-prove" --program "$elf" --input "$SW/seed.bin" --cycles 4096 \
    --proof "$SW/p.bin" --public "$SW/pub.json" >"$SW/pr.log" 2>&1
  PRC=$?
  if [ $PRC -ne 0 ]; then
    grep -q "panicked" "$SW/pr.log" && fail "G10 $name PANIC"
    fail "G10 $name prove rc=$PRC: $(tail -1 "$SW/pr.log")"
  fi
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
    "$BIN/magnetar-verify" --vk "$SW/vk.bin" --cycles 4096 \
    --proof "$SW/p.bin" --public "$SW/pub.json" >"$SW/vf.log" 2>&1 || fail "G10 $name verify"
  grep -q ACCEPT "$SW/vf.log" || fail "G10 $name not ACCEPTED"
  got=$(python3 -c "import json;print(json.load(open('$SW/pub.json'))['output'])" 2>/dev/null)
  [ "$got" = "$modelout" ] || fail "G10 $name output != model"
  PASS=$((PASS+1))
done < "$CORPUS/expect.tsv"
echo "G10 chaos corpus: $PASS/$TOTAL prove+verify green, outputs == model"
[ "$PASS" -eq "$TOTAL" ] || fail "G10 chaos corpus incomplete"

echo "== G11 [PERMANENT GATE] the flag sweep 32..4096: no panic/crash/self-check-fail at ANY budget"
FS=/tmp/stage3-flags; rm -rf "$FS"; mkdir -p "$FS"
cp "$SW/seed.bin" "$FS/seed.bin"
for name in chaos-101 chaos-104 chaos-105 chaos-108 chaos-119; do
  elf="$CORPUS/$name.elf"
  env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=4 \
    "$BIN/magnetar-preprocess" --program "$elf" --vk "$FS/vk.bin" >/dev/null 2>&1 || fail "G11 $name preprocess"
  for CY in 32 64 128 256 512 1024 2048 4096; do
    env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=4 \
      "$BIN/magnetar-prove" --program "$elf" --input "$FS/seed.bin" --cycles $CY \
      --proof "$FS/p.bin" --public "$FS/pub.json" >"$FS/pr.log" 2>&1
    PRC=$?
    if grep -q "panicked" "$FS/pr.log" 2>/dev/null; then fail "G11 $name @$CY PANIC"; fi
    if grep -q "self-check failed" "$FS/pr.log" 2>/dev/null; then fail "G11 $name @$CY self-check failed: $(tail -1 "$FS/pr.log")"; fi
    if [ $PRC -eq 0 ]; then
      env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
        "$BIN/magnetar-verify" --vk "$FS/vk.bin" --cycles $CY \
        --proof "$FS/p.bin" --public "$FS/pub.json" >"$FS/vf.log" 2>&1 || fail "G11 $name @$CY verify"
      grep -q ACCEPT "$FS/vf.log" || fail "G11 $name @$CY not ACCEPTED"
    fi
  done
  echo "G11 $name: flags 32..4096 clean"
done
echo "G11 flag sweep: clean"

run_expect_corpus() {
  local DIR="$1" TAG="$2" CYCLES="$3"
  local SEED="${4:-1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2}"
  local T=/tmp/stage3-$TAG; rm -rf "$T"; mkdir -p "$T"
  printf '%s' "$SEED" > "$T/seed.hex"
  python3 -c "open('$T/seed.bin','wb').write(bytes.fromhex(open('$T/seed.hex').read()))"
  local PASS=0 TOTAL=0
  while IFS=$'\t' read -r name kind bytes retired modelout note; do
    [ "$name" = "name" ] && continue
    [ "$kind" = "prove" ] || continue
    TOTAL=$((TOTAL+1))
    env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=4 \
      "$BIN/magnetar-preprocess" --program "$DIR/$name.elf" --vk "$T/vk.bin" >"$T/pp.log" 2>&1 || fail "$TAG $name preprocess"
    env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" MAGNETAR_THREADS=4 \
      "$BIN/magnetar-prove" --program "$DIR/$name.elf" --input "$T/seed.bin" --cycles "$CYCLES" \
      --proof "$T/p.bin" --public "$T/pub.json" >"$T/pr.log" 2>&1
    PRC=$?
    if [ $PRC -ne 0 ]; then
      grep -q "panicked" "$T/pr.log" && fail "$TAG $name PANIC"
      fail "$TAG $name prove rc=$PRC: $(tail -1 "$T/pr.log")"
    fi
    env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$ROOT/target" \
      "$BIN/magnetar-verify" --vk "$T/vk.bin" --cycles "$CYCLES" \
      --proof "$T/p.bin" --public "$T/pub.json" >"$T/vf.log" 2>&1 || fail "$TAG $name verify"
    grep -q ACCEPT "$T/vf.log" || fail "$TAG $name not ACCEPTED"
    got=$(python3 -c "import json;print(json.load(open('$T/pub.json'))['output'])" 2>/dev/null)
    [ "$got" = "$modelout" ] || fail "$TAG $name output != model (got ${got:0:32}... want ${modelout:0:32}...)"
    PASS=$((PASS+1))
  done < "$DIR/expect.tsv"
  echo "$TAG: $PASS/$TOTAL prove+verify green, outputs == model"
  [ "$PASS" -eq "$TOTAL" ] || fail "$TAG incomplete"
}

echo "== G12 [PERMANENT GATE] the window-overlap class (the crash-hunt guests: stores inside/above the retired window)"
WG=/tmp/stage3-window-overlap; rm -rf "$WG"; mkdir -p "$WG"
python3 scripts/window-overlap-guests.py "$WG" >"$LOGS/g12-gen.log" 2>&1 || fail "G12 generator"
run_expect_corpus "$WG" "G12-window-overlap" 1024

echo "== G13 [PERMANENT GATE] the high-data generator class (24 draws, data at high addresses incl. the old window)"
HG=/tmp/stage3-highdata; rm -rf "$HG"; mkdir -p "$HG"
python3 scripts/gen-highdata.py 24 "$HG" >"$LOGS/g13-gen.log" 2>&1 || fail "G13 generator"
run_expect_corpus "$HG" "G13-highdata" 4096

echo "== G14 [PERMANENT GATE] the randomized RV64I fuzz class (s27 crash-hunt; 60 draws incl. window-region data, every emission length, nohalts)"
FZ=/tmp/stage3-fuzz; rm -rf "$FZ"; mkdir -p "$FZ"
bash scripts/fuzz-rv64i-run.sh 60 31337000 1024 stage3fuzz >"$LOGS/g14-fuzz.log" 2>&1 \
  || { tail -20 "$LOGS/g14-fuzz.log"; fail "G14 randomized fuzz"; }
grep -E "FUZZ-stage3fuzz total=" "$LOGS/g14-fuzz.log" | tee -a "$LOGS/summary.log"
grep -q "CRASH=0" "$LOGS/g14-fuzz.log" || fail "G14 fuzz crashes: $(grep -A3 crashes "$LOGS/g14-fuzz.log" | head -3)"

git worktree remove --force "$BW" >/dev/null 2>&1
echo "stage3-gates: ALL GATES GREEN (G1-G14 asserted)"
exit 0
