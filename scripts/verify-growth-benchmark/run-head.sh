#!/usr/bin/env bash
# Full replay on the measured source checkout. No official check modification.
set -euo pipefail
TASK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$TASK_ROOT"
OUT="${1:-benches/verify-growth-benchmark/head-replay}"
CPUSET="${BENCH_CPUS:-0-7}"
BENCH_THREADS="${BENCH_THREADS:-8}"
mkdir -p "$OUT"
cargo build --release --offline --locked > "$OUT/build.log" 2>&1
bash scripts/selfcheck.sh > "$OUT/selfcheck.log" 2>&1
python3 scripts/verify-growth-benchmark/measure.py calibrate > "$OUT/calibration.log"
python3 scripts/verify-growth-benchmark/source_bind.py . > "$OUT/ancestry.json"
SEED=cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2
for K in 12 20 14; do
  mkdir -p "$OUT/e$K"
  bash scripts/verify-growth-benchmark/trace.sh "guests/scale/bin/fibonacci-scale.e$K.elf" \
    "$SEED" "$((1 << K))" > "$OUT/e$K/trace-count.json"
done
taskset -c "$CPUSET" env RAYON_NUM_THREADS="$BENCH_THREADS" MAGNETAR_THREADS="$BENCH_THREADS" \
  python3 scripts/verify-growth-benchmark/measure.py prepare --repo . --bins target/release \
  --out "$OUT" --seed "$SEED" --points 12 20 14
taskset -c "$CPUSET" env RAYON_NUM_THREADS="$BENCH_THREADS" MAGNETAR_THREADS="$BENCH_THREADS" \
  python3 scripts/verify-growth-benchmark/measure.py measure \
  --arms "HEAD=$OUT=target/release/magnetar-verify" --out "$OUT/timings" --points 12 14 20 --samples 3
