#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
source artifacts/verify-growth/growth-cost/environment.sh
rustc --edition=2021 -C opt-level=3 -C lto=thin -C codegen-units=4 -C panic=abort \
 -L dependency=target/release/deps \
 --extern mprove=target/release/libmprove.rlib \
 --extern mfield=target/release/libmfield.rlib \
 --extern mhash=target/release/libmhash.rlib \
 artifacts/verify-growth/growth-cost/probe.rs -o artifacts/verify-growth/growth-cost/probe
