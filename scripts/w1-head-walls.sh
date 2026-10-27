#!/usr/bin/env bash
# w1-head-walls.sh — HEAD-only stage walls (e16+e18): small exposure job.
# Asserts 2/2 clean prove exits; prints stage walls, per-round walls, CPU-s.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || { echo "W1AB-FAIL: no root" >&2; exit 1; }
die() { echo "W1AB-FAIL: $*" >&2; exit 1; }
ok() { echo "W1AB-OK $*"; }
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --offline --locked >/tmp/w1c-hb.log 2>&1 \
  || { tail -5 /tmp/w1c-hb.log; die "head build"; }
ok "head build ($(git rev-parse --short HEAD))"
POINTS="${POINTS:-16 18}"
QUIET_MAX_S=90 bash scripts/sumcheck-baseline.sh --points "$POINTS" --tag w1-head-walls \
  > /tmp/w1c-head.log 2>&1 || die "head walls harness rc"
EX=$(grep -c '^RUSAGE_EXIT 0' /tmp/w1c-head.log)
{ NPTS=$(echo $POINTS | wc -w); [ "$EX" -eq "$NPTS" ]; } || { grep -E '^RUSAGE_EXIT|FAILED|REJECT' /tmp/w1c-head.log; die "head walls $EX/$NPTS"; }
# scale-level byte-identity evidence: print proof shas
for K in $POINTS; do
  P="benches/prove-rate/attack-sumcheck/w1-head-walls/run/fibonacci-scale.e$K/proof.bin"
  [ -f "$P" ] && echo "HEAD_PROOF_SHA e$K $(sha256sum "$P" | cut -c1-64)" \
    || echo "HEAD_PROOF_SHA e$K MISSING"
done
grep -E "=== prove|^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|verify OK" /tmp/w1c-head.log
echo "--- per-round (bw:rK / vsr):"
grep -E "^\[mpcs-round\] +bw:r[0-9] +[0-9]|^\[vsr\] (instance|row)" /tmp/w1c-head.log | head -70
echo "--- WALLS-SUMMARY-HEAD (final compact block):"
grep -E "^\[c3-timing\] +(vs:outer|pcs:batch|prove_vs)|^RUSAGE_(WALL|CPU)|^PBATCH |proof bytes" /tmp/w1c-head.log
for K in $POINTS; do
  P="benches/prove-rate/attack-sumcheck/w1-head-walls/run/fibonacci-scale.e$K/proof.bin"
  [ -f "$P" ] && echo "HEAD_PROOF_SHA e$K $(sha256sum "$P" | cut -c1-64)" \
    || echo "HEAD_PROOF_SHA e$K MISSING"
done
ok "head walls $EX/$NPTS"
echo "W1AB-HEAD-WALLS-PASS"
