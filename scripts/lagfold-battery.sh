#!/usr/bin/env bash
# lagfold landing battery (s8 verify-lagfold): pin tests + full cargo test +
# byteid A/B vs BASE + selfcheck. Run through beelink-gate at the lagfold HEAD.
# BASE defaults to the first lagfold-engine parent (8ea1b29 — scripts-only);
# override with LAGFOLD_BASE=<rev>.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
BASE="${LAGFOLD_BASE:-8ea1b29}"
echo "==LF-S1 build"; cargo build --release --offline --locked 2>&1 | tail -2; echo "RC_build=$?"
echo "==LF-S2 targeted pins (math + lag kernels)"
cargo test --release --offline --locked -p mpcs lag_ 2>&1 | grep -E "test result|running [0-9]+ test" | head -6
echo "==LF-S3 full cargo test"
cargo test --release --offline --locked 2>&1 | grep -cE "^test result: ok"
cargo test --release --offline --locked 2>&1 | grep -E "FAILED|panicked" | head -5
echo "==LF-S4 byteid A/B (BASE $BASE worktree vs HEAD)"
rm -rf /tmp/lf-base-wt; git worktree add /tmp/lf-base-wt "$BASE" >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/lf-base-wt && CARGO_TARGET_DIR=$PWD/target cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"; bash scripts/byteid.sh /tmp/lf-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?"; grep -c '^[0-9a-f]' /tmp/lf-byteid-base.sha)
bash scripts/byteid.sh /tmp/lf-byteid-new.sha >/dev/null 2>&1; echo "RC_byteid_new=$?"; grep -c '^[0-9a-f]' /tmp/lf-byteid-new.sha
diff /tmp/lf-byteid-base.sha /tmp/lf-byteid-new.sha >/tmp/lf-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/lf-byteid.diff; }
echo "==LF-S5 selfcheck (16 byte-flip rejections must hold)"
bash scripts/selfcheck.sh 2>&1 | grep -E "^(PASS|FAIL|=== RESULT)" | tail -25
echo "==LF-S6 cleanup"
git worktree remove --force /tmp/lf-base-wt >/dev/null 2>&1; echo done
