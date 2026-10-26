#!/usr/bin/env bash
# karatsuba-gate.sh — scalar-karatsuba-clmul acceptance gate (peer 2).
#
# ONE job, ONE host: builds the karatsuba HEAD (arm=new) and BASE_SHA
# (arm=base) extbench binaries, runs the encoder legs interleaved with
# alternating order (round-level A/B on the same host cancels drift),
# checks the encode output digests are IDENTICAL across arms, computes
# per-leg medians and new/base ratios, then runs the fib-e12 verify
# ladder at HEAD.
#
# Kill criteria (any one kills the path):
#   - any mfield test fails at HEAD (full axiom battery + karatsuba pin)
#   - any encoder-leg digest differs across arms (bit-identity broken)
#   - any verify in the e12 ladder rejects
#   - median gain < 5% on any mul-bound leg (seq-col, waves, whole-encode)
#
# Usage: karatsuba-gate.sh [BASE_SHA]    (default: parent of HEAD)
# Env: MU (18), R_SMALL (5), R_WHOLE (3), INNER (4), COLS (64), WAVE (16)
set -euo pipefail
ROOT="$(pwd)"
BASE_SHA="${1:-}"
[ -n "$BASE_SHA" ] || BASE_SHA="$(git -C "$ROOT" rev-parse HEAD~1)"
MU="${MU:-18}"
R_SMALL="${R_SMALL:-5}"
R_WHOLE="${R_WHOLE:-3}"
INNER="${INNER:-4}"
COLS="${COLS:-64}"
WAVE="${WAVE:-16}"
echo "KARATSUBA_GATE head=$(git -C "$ROOT" rev-parse HEAD) base=$BASE_SHA"
echo "KARATSUBA_GATE mu=$MU r_small=$R_SMALL r_whole=$R_WHOLE inner=$INNER cols=$COLS wave=$WAVE nproc=$(nproc)"
echo "DATE $(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "=== [1/5] mfield axiom battery + karatsuba bit-identity pins (HEAD) ==="
# Full battery log tee'd (diet-gate lesson: tail -N hides panic bodies and
# per-target results; set -e/pipefail aborts on any cargo-test failure).
cargo test --release --offline --locked -p mfield 2>&1 | tee "$ROOT/karatsuba-stage1.log" | grep -E "^test |test result|panicked|error" || true
if grep -qE "test result: FAILED|^error(\[|:)" "$ROOT/karatsuba-stage1.log"; then
  echo "KARATSUBA_GATE verdict=kill stage1_failed_test"
  exit 1
fi

echo "=== [2/5] build extbench at HEAD (arm=new) ==="
cargo build --release --offline --locked --bin extbench 2>&1 | tee "$ROOT/karatsuba-stage2.log" | tail -2
NEW_BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release/extbench"
[ -x "$NEW_BIN" ] || { echo "missing $NEW_BIN"; exit 1; }

echo "=== [3/5] build extbench at BASE_SHA (arm=base) ==="
BASE_W=/tmp/karatsuba-base-wt
if [ ! -d "$BASE_W/.git" ]; then
  git -C "$ROOT" worktree add "$BASE_W" "$BASE_SHA"
fi
CARGO_TARGET_DIR="$BASE_W/target" cargo build --release --offline --locked \
  --manifest-path "$BASE_W/Cargo.toml" --bin extbench 2>&1 | tail -2
BASE_BIN="$BASE_W/target/release/extbench"
[ -x "$BASE_BIN" ] || { echo "missing $BASE_BIN (base predates extbench — pass a BASE_SHA with it)"; exit 1; }

LEG_LOG="$ROOT/karatsuba-legs.log"
: > "$LEG_LOG"
run_arm() { # bin tag legs rounds
  "$1" --mu "$MU" --rate-e 2 --tag "$2" --legs "$3" --rounds "$4" \
    --inner "$INNER" --cols "$COLS" --wave "$WAVE" | tee -a "$LEG_LOG" | grep -E "^EXTBENCH round"
}

echo "=== [4/5] interleaved encoder-leg A/B at mu=$MU ==="
for r in $(seq 1 "$R_SMALL"); do
  if [ $((r % 2)) -eq 1 ]; then ORDER="base new"; else ORDER="new base"; fi
  echo "--- small round $r ($ORDER) ---"
  for arm in $ORDER; do
    if [ "$arm" = base ]; then run_arm "$BASE_BIN" base seq-col,waves 1
    else run_arm "$NEW_BIN" new seq-col,waves 1; fi
  done
done
for r in $(seq 1 "$R_WHOLE"); do
  if [ $((r % 2)) -eq 1 ]; then ORDER="base new"; else ORDER="new base"; fi
  echo "--- whole round $r ($ORDER) ---"
  for arm in $ORDER; do
    if [ "$arm" = base ]; then run_arm "$BASE_BIN" base whole-encode 1
    else run_arm "$NEW_BIN" new whole-encode 1; fi
  done
done

echo "=== [5/5] fib-e12 verify ladder at HEAD ==="
bash "$ROOT/scripts/verify-ladder.sh" e12 | tee "$ROOT/karatsuba-ladder.log"
LADDER_ACCEPTS=$(grep -c "verify\[profile\] ACCEPT" "$ROOT/karatsuba-ladder.log" || true)
LADDER_REJECTS=$(grep -c "REJECT" "$ROOT/karatsuba-ladder.log" || true)
[ "$LADDER_ACCEPTS" -ge 2 ] || { echo "KARATSUBA_GATE verdict=kill ladder_accepts=$LADDER_ACCEPTS"; exit 1; }
[ "$LADDER_REJECTS" -eq 0 ] || { echo "KARATSUBA_GATE verdict=kill ladder_rejects=$LADDER_REJECTS"; exit 1; }

echo "=== aggregate ==="
python3 - "$LEG_LOG" <<'PYEOF'
import re, statistics, sys
rounds = {}   # (leg, arm) -> [wall_ms]
digests = {}  # leg -> {digest}
for line in open(sys.argv[1]):
    m = re.match(r"EXTBENCH round leg=(\S+) arm=(\S+) r=\d+ wall_ms=([\d.]+) digest=([0-9a-f]+)", line)
    if not m:
        continue
    leg, arm, ms, dg = m.group(1), m.group(2), float(m.group(3)), m.group(4)
    rounds.setdefault((leg, arm), []).append(ms)
    digests.setdefault(leg, set()).add(dg)
    print(f"EXTBENCH_SAMPLE leg={leg} arm={arm} wall_ms={ms:.2f}")
bad = [l for l, d in digests.items() if len(d) != 1]
if bad:
    print(f"KARATSUBA_GATE verdict=kill digest_mismatch={bad}")
    sys.exit(1)
worst = None
for leg in ["seq-col", "waves", "whole-encode"]:
    if (leg, "base") not in rounds or (leg, "new") not in rounds:
        print(f"KARATSUBA_GATE verdict=kill missing_leg={leg}")
        sys.exit(1)
    b = statistics.median(rounds[(leg, "base")])
    n = statistics.median(rounds[(leg, "new")])
    ratio = n / b
    gain = 1 - ratio
    print(f"KARATSUBA_RATIO leg={leg} base_ms={b:.2f} new_ms={n:.2f} ratio={ratio:.4f} gain={gain*100:.2f}%")
    if worst is None or gain < worst[1]:
        worst = (leg, gain)
if worst[1] < 0.05:
    print(f"KARATSUBA_GATE verdict=kill leg={worst[0]} gain={worst[1]*100:.2f}% (<5%)")
    sys.exit(1)
print(f"KARATSUBA_GATE verdict=green min_gain={worst[1]*100:.2f}% leg={worst[0]}")
PYEOF
