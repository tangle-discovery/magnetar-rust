#!/usr/bin/env bash
# w1-base-retry.sh — finish W1's landing gate: the base worktree build failed
# under disk/CPU pressure last time (RC_base_build=101 with output swallowed).
# This job: build base (main, pre-W1) with the error log KEPT, byteid A/B,
# then e16+e18 stage walls BASE and HEAD back-to-back in one job (same
# conditions), using the already-built HEAD target.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
export CARGO_TARGET_DIR=$PWD/target
echo "==WR-S0 HEAD binaries present?"; ls -la $PWD/target/release/magnetar-prove 2>/dev/null | head -1

echo "==WR-S1 base worktree (main, pre-W1)"
git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1
git worktree add /tmp/w1-base-wt main >/dev/null 2>&1; echo "RC_wt=$?"
(cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=/tmp/w1-base-wt/target
 cargo build --release --offline --locked > /tmp/w1-base-build.log 2>&1
 echo "RC_base_build=$?"
 tail -5 /tmp/w1-base-build.log
 bash scripts/byteid.sh /tmp/w1-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?")

echo "==WR-S2 byteid A/B (main vs HEAD)"
bash scripts/byteid.sh /tmp/w1-byteid-new2.sha >/dev/null 2>&1; echo "RC_byteid_new=$?"
if [ -f /tmp/w1-byteid-base.sha ]; then
  diff /tmp/w1-byteid-base.sha /tmp/w1-byteid-new2.sha >/tmp/w1-byteid.diff 2>&1 && echo BYTEID_IDENTICAL || { echo BYTEID_DIFFERS; head -20 /tmp/w1-byteid.diff; }
else
  echo BYTEID_BASE_MISSING
fi

echo "==WR-S3 stage walls BASE (e16+e18, pre-W1)"
(cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=/tmp/w1-base-wt/target
 cp "$OLDPWD/scripts/sumcheck-baseline.sh" scripts/ 2>/dev/null
 QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "16 18" --tag w1-base2 2>&1 | grep -E "^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_|verify OK|^\[mpcs-round\] +bw:r[0-9] +[0-9]")

echo "==WR-S4 stage walls HEAD (e16+e18, W1)"
QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "16 18" --tag w1-head2 2>&1 | grep -E "^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_|verify OK|^\[mpcs-round\] +bw:r[0-9] +[0-9]"

echo "==WR-S5 cleanup"
git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1; echo done
