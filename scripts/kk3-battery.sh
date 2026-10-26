#!/usr/bin/env bash
# kk3: capture HEAD-side BENCH_EXT raw + the selfcheck FAIL stage name.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
echo "==K3-S1 HEAD BENCH_EXT (raw)"
MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | tail -8
echo "==K3-S2 selfcheck FAIL stage"
bash scripts/selfcheck.sh >/tmp/k3-selfcheck.log 2>&1; echo "RC_selfcheck=$?"
grep -E "^FAIL|^=== " /tmp/k3-selfcheck.log | head -20
echo "==K3-S3 base BENCH_EXT again (main worktree, for the same-job pair)"
git worktree add /tmp/k3-anchor 15903c1 >/dev/null 2>&1
(cd /tmp/k3-anchor && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1
 MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | tail -4)
git worktree remove --force /tmp/k3-anchor >/dev/null 2>&1; echo done
