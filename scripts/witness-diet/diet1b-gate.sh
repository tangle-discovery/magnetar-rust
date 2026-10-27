#!/usr/bin/env bash
# witness-diet DIET#1b rung-A gate (s13-gen2, 2026-10-27). HARD-ASSERTED per
# the measurement-validity rule: every gate asserts explicitly, exits nonzero
# on any failure, raw logs under diet1b-gate-logs/.
#
# Geometry deltas pinned vs rc6 (DIET#1): w_vars STAYS 4096, mosaic l STAYS
# log_t+13 (the rung cuts CONTENT, not the cube: total content 7362 -> 7064
# bits/row-equiv; l would drop only below the 4096 content boundary, which
# this rung does not cross). The pinned content deltas at e8-class fib:
#   comps 58 -> 59; sum_2^li 1,884,736 -> 1,808,448 (= -298 bits/row x 2^8).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LOGS="$ROOT/diet1b-gate-logs"
mkdir -p "$LOGS"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
fails=0
ok()   { printf 'PASS %s\n' "$1"; }
bad()  { printf 'FAIL %s\n' "$1"; fails=$((fails+1)); }

echo "== [1/5] build (release, offline, locked)"
if cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" \
    >"$LOGS/build.log" 2>&1; then ok "build"; else
  bad "build (see $LOGS/build.log)"; exit 1; fi

echo "== [2/5] workspace tests"
if cargo test --release --offline --locked --manifest-path "$ROOT/Cargo.toml" \
    >"$LOGS/tests.log" 2>&1; then ok "cargo test"; else
  bad "cargo test (see $LOGS/tests.log)"; exit 1; fi
t_ok=$(grep -c 'test result: ok' "$LOGS/tests.log" || true)
t_fail=$(grep -c 'test result: FAIL' "$LOGS/tests.log" || true)
[ "$t_fail" = "0" ] && [ "$t_ok" -ge 8 ] && ok "tests ok-lines=$t_ok fail=0" \
  || bad "tests ok-lines=$t_ok fail=$t_fail"
# the DIET#1b behavioral pins (trace satisfies the reshaped s1/s2):
grep -q 'alu_blocks_disjoint_and_tight ... ok' "$LOGS/tests.log" \
  && ok "visa tightness pin (WIDTH=1863)" || bad "visa tightness pin"
grep -q 'documented_total_for_reference_shape ... ok' "$LOGS/tests.log" \
  && ok "layout total pin (4096)" || bad "layout total pin"

echo "== [3/5] fib e12 prove: geometry + roundtrip"
WORK="$LOGS/e12"; mkdir -p "$WORK"
SEED="$WORK/seed.bin"; head -c 32 /dev/urandom > "$SEED" 2>/dev/null || \
  python3 -c "import os,sys; sys.stdout.buffer.write(os.urandom(32))" > "$SEED"
if MAGNETAR_RSS=1 MAGNETAR_MOSAIC_DEBUG=1 "$BIN/magnetar-prove" \
    --program "$ROOT/guests/committed/fibonacci.elf" --input "$SEED" \
    --cycles 4096 --proof "$WORK/proof.bin" --public "$WORK/public.json" \
    >"$LOGS/prove12.log" 2>&1; then ok "prove e12"; else
  bad "prove e12: $(tail -c 300 "$LOGS/prove12.log")"; exit 1; fi
# GEOMETRY PINS (instrument == binary, rc6 numbers reproduced exactly):
gline=$(grep '\[c3-geom\]' "$LOGS/prove12.log" | head -1)
gt=$(printf '%s' "$gline" | sed -n 's/.*log_t=\([0-9]*\).*/\1/p')
gw=$(printf '%s' "$gline" | sed -n 's/.*w_vars=\([0-9]*\).*/\1/p')
[ "$gw" = "4096" ] && ok "w_vars=4096 (unchanged by design)" \
  || bad "w_vars pin: $gline"
gl=$(grep -o 'GDBG geom l=[0-9]*' "$LOGS/prove12.log" | head -1 | cut -d= -f2)
exp_l=$((gt + 13))
[ "$gl" = "$exp_l" ] && ok "mosaic l=$gl = log_t+13 (content rung; cube unchanged)" \
  || bad "mosaic l pin: l=$gl want log_t+13=$exp_l"
gsum=$(grep -o 'GDBG geom l=[0-9]* comps=[0-9]* sum_2^li=[0-9]*' "$LOGS/prove12.log" \
    | head -1 | sed -n 's/.*sum_2^li=\([0-9]*\).*/\1/p')
gcomp=$(grep -o 'GDBG geom l=[0-9]* comps=[0-9]*' "$LOGS/prove12.log" \
    | head -1 | sed -n 's/.*comps=\([0-9]*\).*/\1/p')
if [ "$gt" = "8" ]; then
  [ "$gcomp" = "59" ] && ok "comps=59 (was 58)" || bad "comps pin: $gcomp want 59"
  [ "$gsum" = "1808448" ] && ok "sum_2^li=1808448 = 7064/row-equiv (was 7362; -298 bits/row)" \
    || bad "sum_2^li pin: $gsum want 1808448"
else
  exp_sum=$((7064 * (1 << gt)))
  [ "$gsum" = "$exp_sum" ] && ok "sum_2^li=$gsum = 7064/row-equiv" \
    || bad "sum_2^li pin: $gsum want $exp_sum"
fi
# preprocess + verify roundtrip (vk moved by design; fresh vk):
if "$BIN/magnetar-preprocess" --program "$ROOT/guests/committed/fibonacci.elf" \
    --vk "$WORK/vk.bin" >"$LOGS/prep12.log" 2>&1; then ok "preprocess"; else
  bad "preprocess: $(tail -c 200 "$LOGS/prep12.log")"; fi
if "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 4096 \
    --proof "$WORK/proof.bin" --public "$WORK/public.json" \
    >"$LOGS/verify12.log" 2>&1; then ok "verify accepts"; else
  bad "verify: $(tail -c 300 "$LOGS/verify12.log")"; fi
# tamper: one flipped proof byte must reject
python3 - "$WORK/proof.bin" "$WORK/f.bin" <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
b[len(b)//2] ^= 1
open(sys.argv[2], 'wb').write(b)
EOF
if "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 4096 \
    --proof "$WORK/f.bin" --public "$WORK/public.json" \
    >"$LOGS/verify12t.log" 2>&1; then bad "tamper ACCEPTED"; else ok "tamper rejects"; fi
# cross-version rejection (sign-off condition 2) runs in the A/B script,
# which builds the rc6 base side in the same job.

echo "== [4/5] selfcheck (14 probes incl. rejection suite)"
if bash "$ROOT/scripts/selfcheck.sh" >"$LOGS/selfcheck.log" 2>&1; then
  ok "selfcheck exit 0"
else
  bad "selfcheck (see $LOGS/selfcheck.log)"
fi
sc_fail=$(grep -c '^FAIL\|!! ' "$LOGS/selfcheck.log" || true)
[ "$sc_fail" = "0" ] && ok "selfcheck zero FAIL lines" || bad "selfcheck FAIL lines=$sc_fail"

echo "== [5/5] proof size (e12; informative rung-A scale)"
sz=$(stat -c%s "$WORK/proof.bin")
printf 'INFO proof_bytes=%s\n' "$sz"

echo "== verdict"
if [ "$fails" = "0" ]; then echo "DIET1B-RUNG-A: GREEN"; exit 0
else echo "DIET1B-RUNG-A: RED ($fails failures)"; exit 1; fi
