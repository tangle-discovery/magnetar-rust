#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
unset RUSTC_WRAPPER
export MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8
cargo build --release --offline --locked
cargo test --release --offline --locked -p mprove --lib c3::tests::early_prefix_binds_key_header_input_output_and_commitment -- --exact
cargo test --release --offline --locked -p mprove --lib c3::tests::deterministic_twist_aux_matches_boolean_trace_tables -- --exact
cargo test --release --offline --locked -p mprove --lib c3::tests::c3_roundtrip_wire_and_tamper -- --exact
cargo test --release --offline --locked -p mprove --lib c3::tests::continuity_claims_match_committed_g_and_reject_broken_edges -- --exact
cargo test --release --offline --locked -p mprove --lib c3::tests::records_counter_splice_preserving_xor_is_rejected_by_continuity -- --exact
cargo test --release --offline --locked -p mprove --lib c3::tests::forged_entry_rejected -- --exact
cargo test --release --offline --locked -p mprove --lib c3::tests::c3_second_guest_roundtrip -- --exact
cargo test --release --offline --locked -p mprove --lib pcs::tests -- --test-threads=1
bash scripts/selfcheck.sh
python3 artifacts/prover-rate/algebra/repair_order.py
python3 artifacts/prover-rate/algebra/repair_probe.py
python3 artifacts/prover-rate/algebra/repair_probe.py --guest guests/wide/w-halt-3.elf --out artifacts/prover-rate/algebra/repair-cli-empty
printf 'EARLY_C3_REPAIR_CHECKS_PASS\n'
