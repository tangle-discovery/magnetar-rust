#!/usr/bin/env bash
# w1-ab.sh — W1 landing A/B with a PINNED base commit (the fork point
# ec55dbe, pre-W1): base build + byteid + e16/e18 stage walls, cleanup,
# then HEAD build + byteid + e16/e18 stage walls. One heavy job, sequential
# to respect the gate's disk lifecycle floor.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
BASE_SHA="${BASE_SHA:-ec55dbe}"
STAGES="16 18"

echo "==AB-S1 base worktree at $BASE_SHA (pre-W1)"
git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1
git worktree add --detach /tmp/w1-base-wt "$BASE_SHA" >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=/tmp/w1-base-wt/target
 cargo build --release --offline --locked >/tmp/w1-base-build.log 2>&1
 echo "RC_base_build=$?"; tail -3 /tmp/w1-base-build.log
 bash scripts/byteid.sh /tmp/w1-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?"
 cp "$OLDPWD/scripts/sumcheck-baseline.sh" scripts/ 2>/dev/null
 QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "$STAGES" --tag w1-base3 2>&1 | grep -E "=== prove|^RUSAGE_|verify OK|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^\[mpcs-round\] +bw:r[0-9] +[0-9]")

echo "==AB-S2 base cleanup (disk floor)"
rm -rf /tmp/w1-base-wt/target
git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1

echo "==AB-S3 HEAD build + byteid"
export CARGO_TARGET_DIR=$PWD/target
cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_head_build=$?"
bash scripts/byteid.sh /tmp/w1-byteid-new3.sha >/dev/null 2>&1; echo "RC_byteid_head=$?"
if [ -f /tmp/w1-byteid-base.sha ]; then
  diff /tmp/w1-byteid-base.sha /tmp/w1-byteid-new3.sha >/tmp/w1-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/w1-byteid.diff; }
else
  echo BYTEID_BASE_MISSING
fi

echo "==AB-S4 HEAD stage walls (e16+e18)"
QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "$STAGES" --tag w1-head3 2>&1 | grep -E "=== prove|^RUSAGE_|verify OK|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^\[mpcs-round\] +bw:r[0-9] +[0-9]"

echo "==AB-S5 done"
