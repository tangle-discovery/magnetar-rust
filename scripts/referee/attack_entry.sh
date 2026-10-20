#!/bin/bash
# Referee finding 1 RERUN (the CRITICAL forgery) against the FIXED tree.
#
# Before the fix (rc7, evidence pages/magnetar-rust/review/referee.md): the
# referee patched the interpreter's start address in a /tmp copy of the
# workspace, ran the UNMODIFIED C3 prover on guests/fibonacci.elf from the
# emit block (0x10068), and the pristine jailed verifier ACCEPTED the
# resulting computation-skipping witness with output 0000000000000000 (true
# output 5cc70263e83ced3d) — vk.entry_micro_pc was never read and the state
# tape omitted the M0 pc bits.
#
# After the fix the same attack class is reproduced IN-TREE (no workspace
# patching needed): mvm::run_micro_trace_from reruns the same engine from a
# decoy start micro-pc, prove_c3_with_records proves the resulting legal
# execution, and the verifier must REJECT every variant (emit-block /
# mid-entry / wrong-entry / skip-to-halt) against the honest vk while the
# honest control still verifies.
#
# Evidence command: scripts/referee/attack_entry.sh
# Expected: "test result: ok" for forged_entry_rejected with per-variant
#           "verify REJECTED" lines and a green honest control.
set -u
cd "$(dirname "$0")/../.."
exec cargo test --release --offline -p mprove --lib forged_entry_rejected -- --nocapture
