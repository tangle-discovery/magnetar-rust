#!/usr/bin/env bash
# w1-byteid-phase.sh — phase 1 of the strict W1 gate: byteid A/B only
# (base list persists at /tmp/w1b-base.sha from the previous run; rebuilt
# idempotently if missing). Same assertion discipline as w1-ab-strict.sh.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "W1AB-FAIL: no root" >&2; exit 1; }
BASE_SHA="${BASE_SHA:-ec55dbe}"
WT=/tmp/w1-base-wt
die() { echo "W1AB-FAIL: $*" >&2; exit 1; }
ok() { echo "W1AB-OK $*"; }
cleanup_worktree() {
  local W="$1"
  if [ -e "$W" ]; then
    local BYTES; BYTES="$(du -sb "$W" 2>/dev/null | cut -f1)"
    rm -rf "$W/target" || die "cleanup $W: rm target rc=$?"
    [ ! -e "$W/target" ] || die "cleanup $W: target still present"
    git worktree remove --force "$W" >/dev/null 2>&1 || die "cleanup $W: worktree remove rc=$?"
    [ ! -e "$W" ] || die "cleanup $W: path still present"
    echo "W1AB-CLEANUP_OK $W removed_bytes=${BYTES:-measured-UNKNOWN}"
  else
    echo "W1AB-CLEANUP_OK $W already-absent removed_bytes=0"
  fi
}

echo "==P1[1/5] base byteid list (rebuild if missing)"
if [ ! -s /tmp/w1b-base.sha ]; then
  cleanup_worktree "$WT"
  git worktree add --detach "$WT" "$BASE_SHA" >/dev/null 2>&1 || die "worktree add"
  ( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" \
      && cargo build --release --offline --locked >"$WT/build.log" 2>&1 ) \
    || { tail -5 "$WT/build.log" 2>/dev/null; die "base build"; }
  ( cd "$WT" && export CARGO_TARGET_DIR="$WT/target" && bash scripts/byteid.sh /tmp/w1b-base.sha ) \
    >/dev/null 2>&1 || die "byteid base rc"
  cleanup_worktree "$WT"
fi
[ -s /tmp/w1b-base.sha ] || die "byteid base list missing"
BASELINES=$(grep -c . /tmp/w1b-base.sha)
[ "$BASELINES" -ge 17 ] || die "byteid base short ($BASELINES)"
ok "byteid base ($BASELINES lines, $BASE_SHA)"

echo "==P1[2/5] head build"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --offline --locked >/tmp/w1b-hb.log 2>&1 \
  || { tail -5 /tmp/w1b-hb.log; die "head build"; }
ok "head build ($(git rev-parse --short HEAD))"

echo "==P1[3/5] byteid head + A/B"
bash scripts/byteid.sh /tmp/w1b-head.sha >/dev/null 2>&1 || die "byteid head rc"
[ -s /tmp/w1b-head.sha ] || die "byteid head list empty"
HEADLINES=$(grep -c . /tmp/w1b-head.sha)
[ "$HEADLINES" -eq "$BASELINES" ] || die "byteid line counts differ ($HEADLINES vs $BASELINES)"
if diff -q /tmp/w1b-base.sha /tmp/w1b-head.sha >/dev/null 2>&1; then
  ok "byteid IDENTICAL ($BASELINES/$HEADLINES lines, $BASE_SHA vs HEAD)"
else
  diff /tmp/w1b-base.sha /tmp/w1b-head.sha | head -20
  die "byteid DIFFERS"
fi

echo "==P1[4/5] head pin tests"
cargo test --release --offline --locked -p mpcs blockwise 2>&1 | grep -E "^test result" \
  | awk '{ if ($0 !~ /0 failed/) { print; BAD=1 } } END { exit BAD }' \
  || die "blockwise pins failed"
ok "blockwise pins"

echo "==P1[5/5] selfcheck"
bash scripts/selfcheck.sh >/tmp/w1b-sc.log 2>&1 || { tail -8 /tmp/w1b-sc.log; die "selfcheck rc=$?"; }
grep -E '^PASS=' /tmp/w1b-sc.log | tail -1
ok "selfcheck"
echo "W1AB-PHASE1-PASS"
