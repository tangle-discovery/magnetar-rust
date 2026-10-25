#!/usr/bin/env bash
# W1 landing battery (attack-sumcheck): pin tests + byteid A/B vs main +
# full cargo test + selfcheck + sumcheck stage walls at HEAD (e16+e18).
# Run through beelink-gate at the W1 commit.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
T=$CARGO_TARGET_DIR/release
BASE_REF="${BASE_REF:-main}"

echo "==W1-S1 build"; cargo build --release --offline --locked 2>&1 | tail -2; echo "RC_build=$?"

echo "==W1-S2 targeted pin tests (blockwise byte-identity)"
cargo test --release --offline --locked -p mpcs blockwise 2>&1 | grep -E "test result|running [0-9]+ test" | head -8
cargo test --release --offline --locked -p mpcs --test mosaic_pcs_e2e 2>&1 | grep -E "test result" | head -4

echo "==W1-S3 full cargo test (workspace)"
cargo test --release --offline --locked 2>&1 | grep -cE "^test result: ok"
cargo test --release --offline --locked 2>&1 | grep -E "FAILED|panicked" | head -5

echo "==W1-S4 base worktree ($BASE_REF, pre-W1): byteid + e18 stage walls"
git worktree add /tmp/w1-base-wt "$BASE_REF" >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=$PWD/target
 cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 bash scripts/byteid.sh /tmp/w1-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?")
(cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=$PWD/target
 cp "$OLDPWD/scripts/sumcheck-baseline.sh" scripts/ 2>/dev/null
 bash scripts/sumcheck-baseline.sh --points "18" --tag w1-base 2>&1 | grep -E "^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_|PBATCH geom|verify OK")

echo "==W1-S4b byteid A/B ($BASE_REF vs HEAD)"
bash scripts/byteid.sh /tmp/w1-byteid-new.sha >/dev/null 2>&1; echo "RC_byteid_new=$?"
diff /tmp/w1-byteid-base.sha /tmp/w1-byteid-new.sha >/tmp/w1-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/w1-byteid.diff; }

echo "==W1-S5 stage walls at HEAD (e16+e18)"
QUIET_MAX_S=900 bash scripts/sumcheck-baseline.sh --points "16 18" --tag w1-head 2>&1 | grep -E "^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_|PBATCH geom|verify OK|^\[mpcs-round\] +bw:r[0-9] |^\[vsr\] (instance|row)"

echo "==W1-S6 selfcheck"
bash scripts/selfcheck.sh 2>&1 | tail -3

echo "==W1-S7 cleanup"
git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1; echo done
