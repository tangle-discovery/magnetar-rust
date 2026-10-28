---
kind: process
---
# Exact proposals to root

Worker ref: `refs/disco/magnetar-rust-sandbox-20261028a/sandbox-52b14601be72`. Production source base: `9a945f6`. Only the root owns `handoff.md`, `gaps.json`, release refs and required-claim disposition; this worker has changed none of those files.

For `reference-rv64i`, replace the inherited “only own reference interpreters” evidence gap with the checked external comparison: pinned QEMU 10.1.2, unchanged delivered ELF bytes, all 15 guests * eight seeds =120 matches against actual Magnetar `mvm::interp::run`, plus eight ABI boundary cases. Exact identities, argv, bytes, costs and rerunnable checker are committed. Fresh hidden inputs and the fixed check's interpreter remain unavailable; do not claim that exact hidden-input regime or arbitrary Harvard-generated-ELF coverage. Root may run the same QEMU adapter with supplied check seeds to close that narrower missing comparison.

For `reference-second-zkvm`, replace “no actual external execution/proof evidence” with pinned RV64 Jolt: 120 matching executions, 64 accepted Dory proofs for eight guests * eight inputs, eight accepted ECALL boundary proofs, 72 independent saved-byte reverifications, changed-input/output rejection, and corrupted-proof rejection. **Keep the required claim open.** Seven high-stack workloads still need 56 proofs in the same seed set. Their actual zero-seed proving commands all fail on a 16 GiB allocation in this 16 GiB sandbox; output agreement is already checked and cannot substitute for proofs.

The precise acceptance test for remaining closure is 120/120 workload proofs and 15/15 guests, all outputs equal to the QEMU rows, all serialized proof bytes accepted by the matching external verifier, and input/output corruption rejected. Preserve byte/segment addresses, initial SP and custom ECALL behavior. Admit a larger sandbox and rerun the seven-stack-guest proving cases with an adequately increased address-space cap, or validate the lower-memory pinned Akita route. Akita produced a verified Fibonacci control proof, but its LZ4 high-stack attempt failed on an 8 GiB allocation under a 14 GiB cap. It adds no missing workload coverage; all 56 remaining workload proofs stay open. Measured full Dory proof RSS and adequate hardware capacity remain UNKNOWN.

Rerun checked evidence from the repo root: `python3 references/rv64/audit_evidence.py --self-test --reverify`. Expected line: `REFERENCE_AUDIT qemu=120/120 jolt_execute=120/120 jolt_proved=64/120 abi_proved=8/8 high_stack_proofs=UNKNOWN`.
