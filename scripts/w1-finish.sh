#!/usr/bin/env bash
# w1-finish.sh — finish W1's A/B: byteid diff from the persisted hash lists
# (base at ec55dbe from the previous job, HEAD at f7907cb from the battery),
# then base and HEAD e16/e18 stage walls back-to-back. Idempotent: re-runs
# byteid on whichever side is missing.
set +e
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
BASE_SHA="${BASE_SHA:-ec55dbe}"

echo "==FIN-S1 byteid lists present?"
ls -la /tmp/w1-byteid-base.sha /tmp/w1-byteid-new.sha 2>&1
wc -l /tmp/w1-byteid-base.sha /tmp/w1-byteid-new.sha 2>/dev/null

echo "==FIN-S2 rebuild whichever byteid side is missing"
export CARGO_TARGET_DIR=$PWD/target
if [ ! -s /tmp/w1-byteid-base.sha ]; then
  git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1
  git worktree add --detach /tmp/w1-base-wt "$BASE_SHA" >/dev/null 2>&1
  (cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=/tmp/w1-base-wt/target
   cargo build --release --offline --locked >/dev/null 2>&1
   bash scripts/byteid.sh /tmp/w1-byteid-base.sha >/dev/null 2>&1; echo "RC_byteid_base=$?")
  rm -rf /tmp/w1-base-wt/target; git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1
fi
if [ ! -s /tmp/w1-byteid-new.sha ]; then
  cargo build --release --offline --locked >/dev/null 2>&1
  bash scripts/byteid.sh /tmp/w1-byteid-new.sha >/dev/null 2>&1; echo "RC_byteid_head=$?"
fi

echo "==FIN-S3 byteid A/B (ec55dbe pre-W1 vs HEAD)"
if [ -s /tmp/w1-byteid-base.sha ] && [ -s /tmp/w1-byteid-new.sha ]; then
  N=$(wc -l < /tmp/w1-byteid-base.sha)
  diff /tmp/w1-byteid-base.sha /tmp/w1-byteid-new.sha >/tmp/w1-byteid.diff 2>&1 \
    && echo "BYTEID_IDENTICAL ($N lines)" || { echo BYTEID_DIFFERS; head -20 /tmp/w1-byteid.diff; }
else
  echo BYTEID_STILL_MISSING
fi

echo "==FIN-S4 HEAD build + stage walls (e16+e18)"
cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_head_build=$?"
QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "16 18" --tag w1-head4 2>&1 | grep -E "=== prove|^RUSAGE_|verify OK|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^\[mpcs-round\] +bw:r[0-9] +[0-9]"

echo "==FIN-S5 base stage walls (e16+e18)"
git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1
git worktree add --detach /tmp/w1-base-wt "$BASE_SHA" >/dev/null 2>&1
(cd /tmp/w1-base-wt && export CARGO_TARGET_DIR=/tmp/w1-base-wt/target
 cargo build --release --offline --locked >/dev/null 2>&1; echo "RC_base_build=$?"
 cp "$OLDPWD/scripts/sumcheck-baseline.sh" scripts/ 2>/dev/null
 QUIET_MAX_S=600 bash scripts/sumcheck-baseline.sh --points "16 18" --tag w1-base4 2>&1 | grep -E "=== prove|^RUSAGE_|verify OK|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^\[mpcs-round\] +bw:r[0-9] +[0-9]")
rm -rf /tmp/w1-base-wt/target; git worktree remove --force /tmp/w1-base-wt >/dev/null 2>&1

echo "==FIN-S6 done"
