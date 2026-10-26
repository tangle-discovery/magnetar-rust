#!/usr/bin/env bash
# kk5: the SUBMIT-BAR A/B — the commit LEG (commit + open at e16/e18
# engine shapes) on c934a28 (K1-only) vs HEAD, same job, same slice.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
echo "==K5-S0 build HEAD"; cargo build --release --offline --locked >/dev/null 2>&1; echo "RC=$?"
echo "==K5-S1 worktree c934a28 (K1-only)"
git worktree add /tmp/k5-base c934a28 >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/k5-base && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 echo "-- BASE leg (K1-only):"
 env MAGNETAR_TIMING=1 $PWD/target/release/commit-bench --leg 2>&1 | grep -E "^cb: leg|^cb: after|mpcs-timing")
echo "==K5-S2 HEAD leg (same job, back-to-back)"
env MAGNETAR_TIMING=1 $T/commit-bench --leg 2>&1 | grep -E "^cb: leg|^cb: after|mpcs-timing"
echo "==K5-S3 BASE leg again (order-fairness repeat)"
(cd /tmp/k5-base && env MAGNETAR_TIMING=1 $PWD/target/release/commit-bench --leg 2>&1 | grep -E "^cb: leg:commit|^cb: leg:open")
echo "==K5-S4 HEAD leg again"
env MAGNETAR_TIMING=1 $T/commit-bench --leg 2>&1 | grep -E "^cb: leg:commit|^cb: leg:open"
echo "==K5-S5 cleanup"
git worktree remove --force /tmp/k5-base >/dev/null 2>&1; echo done
