#!/usr/bin/env bash
# kk4: same-job 1-thread kernel A/B: c934a28 (K1) vs HEAD (K1+K2+K4).
# commit-bench --extend on both + --lib BENCH_EXT (mu=20) on both.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
echo "==K4-S0 build HEAD"; cargo build --release --offline --locked >/dev/null 2>&1; echo "RC=$?"
echo "==K4-S1 worktree c934a28 (K1-only)"
git worktree add /tmp/k4-base c934a28 >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/k4-base && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 echo "-- base commit-bench --extend:"
 $PWD/target/release/commit-bench --extend 2>/dev/null | grep "^cb: ext"
 echo "-- base BENCH_EXT (mu20, --lib):"
 MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs --lib bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL")
echo "==K4-S2 HEAD"
echo "-- HEAD commit-bench --extend:"
$T/commit-bench --extend 2>/dev/null | grep "^cb: ext"
echo "-- HEAD BENCH_EXT (mu20, --lib):"
MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs --lib bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL"
echo "==K4-S3 cleanup"
git worktree remove --force /tmp/k4-base >/dev/null 2>&1; echo done
