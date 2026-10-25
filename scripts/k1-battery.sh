#!/usr/bin/env bash
# K1 landing battery (attack-commit): pin test + byteid A/B vs parent +
# commit-bench extend/leg re-run for the kernel A/B. Run through beelink-gate
# at the K1 commit; the baseline bench ran at 14b0b5a (pre-K1).
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
echo "==K1-S1 build"; cargo build --release --offline --locked 2>&1 | tail -2; echo "RC_build=$?"
echo "==K1-S2 targeted pin + rs tests"
cargo test --release --offline --locked -p mpcs shift_butterfly 2>&1 | grep -E "test result|running" | head -4
echo "==K1-S3 full cargo test"
cargo test --release --offline --locked 2>&1 | grep -cE "^test result: ok"
cargo test --release --offline --locked 2>&1 | grep -E "FAILED|panicked" | head -5
echo "==K1-S4 byteid A/B (parent 14b0b5a worktree vs K1 HEAD)"
git worktree add /tmp/k1-base-wt 14b0b5a >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/k1-base-wt && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"; bash scripts/byteid.sh /tmp/k1-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?")
bash scripts/byteid.sh /tmp/k1-byteid-new.sha >/dev/null 2>&1; echo "RC_byteid_new=$?"
diff /tmp/k1-byteid-base.sha /tmp/k1-byteid-new.sha >/tmp/k1-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/k1-byteid.diff; }
echo "==K1-S5 commit-bench extend+leg at K1 HEAD (A/B vs baseline log)"
env MAGNETAR_TIMING=1 MAGNETAR_ROUND_TIMING=1 $T/commit-bench --extend --leg 2>&1 | grep -E "^cb:|==" | head -40
echo "==K1-S6 selfcheck"
bash scripts/selfcheck.sh 2>&1 | tail -3
echo "==K1-S7 cleanup"
git worktree remove --force /tmp/k1-base-wt >/dev/null 2>&1; echo done
