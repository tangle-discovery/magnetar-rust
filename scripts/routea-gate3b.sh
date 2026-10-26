#!/usr/bin/env bash
# routea-gate3b.sh — Route A phase-3b: the WARM LADDER on committed route-A
# artifacts (three shapes), warm-median AND compute-only readings, with the
# sign-off gate asserted: warm growth e12->top <=2x on >=2 of 3 shapes.
# Also prints the paper-delta table (warm absolutes vs ePrint 2026/2423's
# 11-13 ms verify). HARDENED per the ledger MEASUREMENT-VALIDITY RULE.
set -u
set -o pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR=$ROOT/target
LOGDIR="${ROUTEA_LOGDIR:-/tmp/routea-gate3b}"
mkdir -p "$LOGDIR"

fail() { echo "ROUTEA-GATE3B FAIL: $1" >&2; exit 1; }
evidence() { echo "EVIDENCE $1"; }

RUNGS="fibonacci-scale/e12 fibonacci-scale/e16 fibonacci-scale/e18 fibonacci-scale/e20 stream-copy-scale/e12 stream-copy-scale/e20 tapeflood-scale/e12 tapeflood-scale/e14 tapeflood-scale/e16"
if bash scripts/verify-warm.sh $RUNGS >"$LOGDIR/warm.log" 2>&1; then
  wrc=0
else
  wrc=$?
fi
grep -E "^EVIDENCE (warm|compute-only)" "$LOGDIR/warm.log" | sed 's/^/  /'
[ "$wrc" = 0 ] || { tail -10 "$LOGDIR/warm.log" >&2; fail "verify-warm rc=$wrc (log $LOGDIR/warm.log)"; }

# per-rung warm medians from the EVIDENCE lines
med() { grep -E "^EVIDENCE warm $1 e$2 " "$LOGDIR/warm.log" | grep -oE 'median\(run2\.\.[0-9]+\)=[0-9.]+' | cut -d= -f2; }
comp() { grep -E "^EVIDENCE compute-only $1 e$2 " "$LOGDIR/warm.log" | grep -oE 'run2 = [0-9.]+' | cut -d' ' -f3; }
qflag() { grep -E "^EVIDENCE warm $1 e$2 " "$LOGDIR/warm.log" | grep -oE '\[(quiet|CONTENDED)\]' | tr -d '[]'; }

F12=$(med fibonacci-scale 12); F16=$(med fibonacci-scale 16); F18=$(med fibonacci-scale 18); F20=$(med fibonacci-scale 20)
S12=$(med stream-copy-scale 12); S20=$(med stream-copy-scale 20)
T12=$(med tapeflood-scale 12); T14=$(med tapeflood-scale 14); T16=$(med tapeflood-scale 16)
for v in F12 F16 F18 F20 S12 S20 T12 T14 T16; do
  [ -n "${!v}" ] || fail "missing warm median for $v (log $LOGDIR/warm.log)"
done
GF=$(python3 -c "print(f'{$F20/$F12:.2f}')")
GS=$(python3 -c "print(f'{$S20/$S12:.2f}')")
GT=$(python3 -c "print(f'{$T16/$T12:.2f}')")
evidence "WARM-GROWTH fibonacci e12->e20: ${F12} -> ${F20} ms = ${GF}x [$(qflag fibonacci-scale 12)/$(qflag fibonacci-scale 20)]"
evidence "WARM-GROWTH stream-copy e12->e20: ${S12} -> ${S20} ms = ${GS}x [$(qflag stream-copy-scale 12)/$(qflag stream-copy-scale 20)]"
evidence "WARM-GROWTH tapeflood e12->e16: ${T12} -> ${T16} ms = ${GT}x [$(qflag tapeflood-scale 12)/$(qflag tapeflood-scale 16)]"

CF12=$(comp fibonacci-scale 12); CF16=$(comp fibonacci-scale 16); CF18=$(comp fibonacci-scale 18); CF20=$(comp fibonacci-scale 20)
CS12=$(comp stream-copy-scale 12); CS20=$(comp stream-copy-scale 20)
CT12=$(comp tapeflood-scale 12); CT14=$(comp tapeflood-scale 14); CT16=$(comp tapeflood-scale 16)
CGF=$(python3 -c "print(f'{$CF20/$CF12:.2f}')")
CGS=$(python3 -c "print(f'{$CS20/$CS12:.2f}')")
CGT=$(python3 -c "print(f'{$CT16/$CT12:.2f}')")
evidence "COMPUTE-ONLY fibonacci e12->e20: ${CF12} -> ${CF20} ms = ${CGF}x"
evidence "COMPUTE-ONLY stream-copy e12->e20: ${CS12} -> ${CS20} ms = ${CGS}x"
evidence "COMPUTE-ONLY tapeflood e12->e16: ${CT12} -> ${CT16} ms = ${CGT}x"

# paper-delta table (ePrint 2026/2423: verify 11-13 ms at 2^22)
echo "PAPER-DELTA (paper verify 11-13 ms @ 2^22; our e20 = 2^20 cycles):"
echo "  fibonacci e12 ${F12}ms e16 ${F16}ms e18 ${F18}ms e20 ${F20}ms vs paper 11-13ms"
echo "  stream-copy e12 ${S12}ms e20 ${S20}ms; tapeflood e12 ${T12}ms e14 ${T14}ms e16 ${T16}ms"

# sign-off gate: <=2x warm-median growth on >=2 of 3 shapes
PASS2=0
python3 -c "import sys; sys.exit(0 if $GF <= 2.0 else 1)" && PASS2=$((PASS2+1))
python3 -c "import sys; sys.exit(0 if $GS <= 2.0 else 1)" && PASS2=$((PASS2+1))
python3 -c "import sys; sys.exit(0 if $GT <= 2.0 else 1)" && PASS2=$((PASS2+1))
evidence "WARM GATE: ${PASS2}/3 shapes <=2x warm-median growth (need >=2)"
[ "$PASS2" -ge 2 ] || fail "warm gate: only ${PASS2}/3 shapes <=2x (need >=2)"

echo "ROUTEA-GATE3B COMPLETE: ALL GATES GREEN"
exit 0
