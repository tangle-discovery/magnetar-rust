#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export CARGO_HOME=/home/agent/.cargo RUSTUP_HOME=/home/agent/.rustup
export PATH=/home/agent/.cargo/bin:"$PATH" RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=
python3 work/verify-growth/adversarial-references/capture.py rebuild-offline cargo build --release --offline --locked
python3 work/verify-growth/adversarial-references/capture.py compile-forge rustc --edition=2021 -O -C panic=abort work/verify-growth/adversarial-references/native-forge.rs -L dependency=target/release/deps --extern mprove=target/release/libmprove.rlib --extern mvm=target/release/libmvm.rlib -o work/verify-growth/adversarial-references/artifacts/native-forge
python3 work/verify-growth/adversarial-references/native_probes.py
python3 work/verify-growth/adversarial-references/capture.py fresh-landlock-verify python3 work/verify-growth/adversarial-references/landlock_verify.py
python3 work/verify-growth/adversarial-references/adapter_canary.py
python3 work/verify-growth/adversarial-references/qemu_matrix.py
python3 work/verify-growth/adversarial-references/prove_workloads.py
python3 work/verify-growth/adversarial-references/fips_references.py
python3 work/verify-growth/adversarial-references/evm_references.py
python3 work/verify-growth/adversarial-references/capture.py relevant-scenarios cargo test --release --offline --locked -p mprove --test fresh_witness --test memstages_props --test memwire_props --test shift_witness_prop
python3 work/verify-growth/adversarial-references/capture.py all-workload-properties cargo test --release --offline --locked -p mvm --test workloads
python3 work/verify-growth/adversarial-references/capture.py selfcheck bash scripts/selfcheck.sh
