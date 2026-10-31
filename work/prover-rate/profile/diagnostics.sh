#!/usr/bin/env bash
# Run after the timed native profile, so these diagnostics do not contend with it.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="/opt/cache/cargo/bin:$PATH"
unset RUSTC_WRAPPER
OUT="$PWD/work/prover-rate/profile/artifacts"
rustc --edition=2021 -C opt-level=3 -C panic=abort -L dependency=target/release/deps \
 --extern mprove=target/release/libmprove.rlib --extern mpcs=target/release/libmpcs.rlib \
 work/prover-rate/profile/proof-work.rs -o "$OUT/proof-work"
"$OUT/proof-work" "$OUT/proof.bin" "$OUT/vk.bin" 3 >"$OUT/proof-work.json"
rustc --edition=2021 -C opt-level=3 -C panic=abort -L dependency=target/release/deps \
 --extern mprove=target/release/libmprove.rlib --extern mvm=target/release/libmvm.rlib \
 work/prover-rate/profile/tape-support.rs -o "$OUT/tape-support"
"$OUT/tape-support" guests/scale/bin/fibonacci-scale.e20.elf "$OUT/input.bin" >"$OUT/tape-support.json"
python3 work/prover-rate/profile/summarize.py
python3 work/prover-rate/profile/representation.py
python3 work/prover-rate/profile/paper-costs.py
python3 work/prover-rate/profile/check-packet.py --canaries
python3 work/prover-rate/profile/write-report.py
