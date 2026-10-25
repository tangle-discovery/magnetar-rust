#!/usr/bin/env bash
# K2 landing battery (attack-commit): pin test + byteid A/B vs main +
# K2 landing battery: byteid A/B vs c934a28 (pre-K2) + BENCH_EXT + bench A/B + selfcheck.
# Run through beelink-gate at the K2 commit (970ceca or later).
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
echo "==K2-S1 build"; cargo build --release --offline --locked 2>&1 | tail -2; echo "RC_build=$?"
echo "==K2-S2 targeted pin + rs tests"
cargo test --release --offline --locked -p mpcs shift 2>&1 | grep -E "test result|running" | head -6
echo "==K2-S3 full cargo test"
cargo test --release --offline --locked 2>&1 | grep -cE "^test result: ok"
cargo test --release --offline --locked 2>&1 | grep -E "FAILED|panicked" | head -5
echo "==K2-S4 base worktree (c934a28 = pre-K2): BENCH_EXT numbers"
git worktree add /tmp/k2-base-wt c934a28 >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/k2-base-wt && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --exact --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL"
 bash scripts/byteid.sh /tmp/k2-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?")
echo "==K2-S4b byteid A/B (main vs HEAD)"
bash scripts/byteid.sh /tmp/k2-byteid-new.sha >/dev/null 2>&1; echo "RC_byteid_new=$?"
diff /tmp/k2-byteid-base.sha /tmp/k2-byteid-new.sha >/tmp/k2-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/k2-byteid.diff; }
echo "==K2-S5 extend kernel A/B at HEAD + commit-bench leg"
MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --exact --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL"
env MAGNETAR_TIMING=1 MAGNETAR_ROUND_TIMING=1 $T/commit-bench --kernels --extend --leg 2>&1 | grep -E "^cb:|==|mpcs-timing" | head -40
echo "==K2-S6 selfcheck"
bash scripts/selfcheck.sh 2>&1 | tail -3
echo "==K2-S7 cleanup"
git worktree remove --force /tmp/k2-base-wt >/dev/null 2>&1; echo done
