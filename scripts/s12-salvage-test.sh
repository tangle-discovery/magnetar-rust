#!/usr/bin/env bash
# s12-salvage-test.sh — salvage gate 1: offline-locked build + FULL workspace
# test with hard failure propagation (MEASUREMENT-VALIDITY RULE). Asserts the
# W2 pin (sparse_outer_fused_matches_separate) and the W1 blockwise pins by
# NAME in the same job as the full suite. Any failure -> S12T-FAIL exit 1.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "S12T-FAIL: no root" >&2; exit 1; }
die() { echo "S12T-FAIL: $*" >&2; exit 1; }
ok()  { echo "S12T-OK $*"; }
export CARGO_TARGET_DIR="$PWD/target"

echo "==S12T[1/4] build (offline --locked) @ $(git rev-parse --short HEAD)"
cargo build --release --offline --locked >/tmp/s12t-build.log 2>&1 \
  || { tail -8 /tmp/s12t-build.log; die "build rc"; }
ok "build"

echo "==S12T[2/4] pin tests by name"
PINLOG=/tmp/s12t-pins.log
cargo test --release --offline --locked -p mspartan sparse_outer_fused_matches_separate >"$PINLOG" 2>&1
RC=$?
grep -E "test result|^test .*(ok|FAILED)" "$PINLOG" | tail -3
[ $RC -eq 0 ] || { tail -20 "$PINLOG"; die "W2 pin rc=$RC"; }
grep -q "^test .*sparse_outer_fused_matches_separate .*ok$" "$PINLOG" \
  || die "W2 pin not found/ok in output"
cargo test --release --offline --locked -p mpcs blockwise >>"$PINLOG" 2>&1
RC=$?
grep -E "test result" "$PINLOG" | tail -3
[ $RC -eq 0 ] || { tail -20 "$PINLOG"; die "W1 blockwise pins rc=$RC"; }
BWPINS=$(grep -cE "^test .*blockwise.* \.\.\. ok$" "$PINLOG")
[ "$BWPINS" -ge 3 ] || die "W1 blockwise pins ok-count $BWPINS < 3"
ok "W2 pin (fused==separate) + $BWPINS W1 blockwise pins"

echo "==S12T[3/4] full workspace tests"
TLOG=/tmp/s12t-tests.log
cargo test --release --offline --locked >"$TLOG" 2>&1 || true
OKBINS=$(grep -cE '^test result: ok' "$TLOG")
FAILEDBINS=$(grep -cE '^test result: FAILED' "$TLOG")
ERRS=$(grep -cE 'error\[|error:' "$TLOG" || true)
FAILEDTESTS=$(grep -cE '^test .* FAILED$' "$TLOG" || true)
echo "ok-bins=$OKBINS failed-bins=$FAILEDBINS failed-tests=$FAILEDTESTS errors=$ERRS"
[ "$FAILEDBINS" -eq 0 ] && [ "$ERRS" -eq 0 ] && [ "$OKBINS" -ge 50 ] \
  || { grep -E '^test result: FAILED|^test .* FAILED$|error\[' "$TLOG" | head -10; die "workspace tests"; }
ok "workspace tests ($OKBINS ok-bins, 0 failed)"

echo "==S12T[4/4] summary"
echo "HEAD $(git rev-parse --short HEAD): build ok, W1+W2 pins ok, $OKBINS ok-bins, 0 failures."
echo "S12T-PASS"
