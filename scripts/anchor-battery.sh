#!/usr/bin/env bash
# anchor-battery: pre-K1 extend-kernel numbers at main 15903c1 (BENCH_EXT
# mu=20 shape) — the true A/B base for K1/K2/K4 (vs the same test at HEAD).
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
echo "==AN-S1 main worktree (15903c1, pre-K1/K2/K4)"
git worktree add /tmp/anchor-main 15903c1 >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/anchor-main && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL")
echo "==AN-S2 same test at HEAD"
MAGNETAR_BENCH_EXT=1 cargo test --release --offline --locked -p mpcs bench_extend_mu20_e3 -- --nocapture 2>&1 | grep -E "BENCH_EXT|BENCH_MUL"
echo "==AN-S3 cleanup"
git worktree remove --force /tmp/anchor-main >/dev/null 2>&1; echo done
