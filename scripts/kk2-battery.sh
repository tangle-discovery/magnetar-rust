#!/usr/bin/env bash
# kk2-battery: scalar-batched addmul dispatch flip + the SAME-JOB pre-K1
# anchor A/B + whole-prove e16/e18 checkpoint. HEAD >= dispatch flip.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
echo "==K2X-S1 build"; cargo build --release --offline --locked >/tmp/kk2-build.log 2>&1; echo "RC_build=$?"; tail -2 /tmp/kk2-build.log
echo "==K2X-S2 full cargo test (captured)"
cargo test --release --offline --locked >/tmp/kk2-test.log 2>&1; echo "RC_testall=$?"
echo "ok_lines=$(grep -cE '^test result: ok' /tmp/kk2-test.log)"
grep -E "^test result: FAILED|error\[|error:|panicked" /tmp/kk2-test.log | head -8
echo "==K2X-S3 ANCHOR: BENCH_EXT same-job A/B (main 15903c1 pre-K1 vs HEAD)"
git worktree add /tmp/kk2-anchor 15903c1 >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/kk2-anchor && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL")
echo "-- HEAD:"
MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL"
echo "==K2X-S4 commit-bench kernels+extend+leg at HEAD"
env MAGNETAR_TIMING=1 MAGNETAR_ROUND_TIMING=1 $T/commit-bench --kernels --extend --leg 2>&1 | grep -E "^cb: (kern|ext|leg|cpu|cgroup)|mpcs-timing" | head -45
echo "==K2X-S5 whole-prove checkpoint e16/e18 (fibonacci-scale)"
env MAGNETAR_TIMING=1 MAGNETAR_RSS=1 bash scripts/bench-scale2.sh --tag attackcommit-k2k4 --guests fibonacci-scale --points "16 18" --repeats 1 --skip-build 2>&1 | grep -E "outcome=|LAUNCHED|row" | head -8
echo "==K2X-S6 selfcheck"
bash scripts/selfcheck.sh >/tmp/kk2-selfcheck.log 2>&1; echo "RC_selfcheck=$?"; tail -2 /tmp/kk2-selfcheck.log
echo "==K2X-S7 cleanup"
git worktree remove --force /tmp/kk2-anchor >/dev/null 2>&1; echo done
