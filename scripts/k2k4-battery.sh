#!/usr/bin/env bash
# K2+K4 landing battery (attack-commit): full tests (captured), byteid A/B
# vs c934a28 (K1-only, pre-K2/K4), extend+leg bench A/B, selfcheck.
# Run through beelink-gate at HEAD (>= 5507eab).
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
echo "==KK-S1 build"; cargo build --release --offline --locked >/tmp/kk-build.log 2>&1; echo "RC_build=$?"; tail -2 /tmp/kk-build.log
echo "==KK-S2 full cargo test (captured)"
cargo test --release --offline --locked >/tmp/kk-test.log 2>&1; echo "RC_testall=$?"
echo "ok_lines=$(grep -cE '^test result: ok' /tmp/kk-test.log)"
grep -E "^test result: FAILED|error\[|error:|panicked" /tmp/kk-test.log | head -10
grep -E "shift_butterfly|addmul_slice|eval_positions" /tmp/kk-test.log | head -6
echo "==KK-S3 byteid A/B (c934a28 pre-K2K4 vs HEAD)"
git worktree add /tmp/kk-base-wt c934a28 >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/kk-base-wt && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 bash scripts/byteid.sh /tmp/kk-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?")
bash scripts/byteid.sh /tmp/kk-byteid-new.sha >/dev/null 2>&1; echo "RC_byteid_new=$?"
diff /tmp/kk-byteid-base.sha /tmp/kk-byteid-new.sha >/tmp/kk-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/kk-byteid.diff; }
echo "==KK-S4 BENCH_EXT A/B at HEAD"
MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL"
echo "==KK-S5 commit-bench kernels+extend+leg at HEAD"
env MAGNETAR_TIMING=1 MAGNETAR_ROUND_TIMING=1 $T/commit-bench --kernels --extend --leg 2>&1 | grep -E "^cb:|mpcs-timing" | head -50
echo "==KK-S6 selfcheck"
bash scripts/selfcheck.sh >/tmp/kk-selfcheck.log 2>&1; echo "RC_selfcheck=$?"; tail -3 /tmp/kk-selfcheck.log
echo "==KK-S7 cleanup"
git worktree remove --force /tmp/kk-base-wt >/dev/null 2>&1; echo done
