---
kind: evidence
---
# Seven high-stack guests: actual proving resource failure

All seven delivered high-stack guests executed in pinned RV64 Jolt with matching QEMU/Magnetar outputs. With the full 32-bit RAM layout and unchanged initial `sp=0xfffff000`, each actual Dory proving attempt on the zero seed aborted on `memory allocation of 17179869184 bytes failed`. No verified proof exists for those cases. The remaining seven seeds per guest were executed successfully but were not individually re-attempted for proving after this common zero-seed blocker.

The [seven commands, environments, return codes, resource limits, CPU/wall costs and errors](../../../references/rv64/evidence/jolt-memory-attempts.json) are saved with [individual logs](../../../references/rv64/evidence/jolt-memory-attempts/). Each process used `JOLT_FULL_RAM=1`, four Rayon threads and `RLIMIT_AS=12884901888` (12 GiB) to preserve the allocated sandbox. [hardware.json](../../../references/rv64/evidence/hardware.json) reports cgroup `memory.max=17179869184` (16 GiB). Full-RAM tracing measured about 4 GiB peak RSS. A single additional 16 GiB allocation cannot fit alongside the execution/prover state in this sandbox; that is a resource observation/inference, not proof that Jolt or the deliverable is impossible.

The dense RAM domain follows the unchanged high stack: approximately 2^29 doublewords. In the pinned Jolt witness/prover sources, `materialize_ram_val_final<F>` and RAM-address equality tables can materialize a field element per RAM word. A Dory scalar occupies 32 bytes; 2^29 * 32 = 17179869184. The actual allocator error establishes the requested size; it does not identify every future peak or prove that one larger box would suffice. See the exact source/file hashes in [sources.json](../../../references/rv64/evidence/sources.json), especially `crates/jolt-witness/src/backend/trace/ram.rs` and `crates/jolt-kernels/src/optimized/ram_val_check.rs`.

Recheck in the allocated sandbox after bootstrap:

```sh
python3 references/rv64/jolt_memory_attempts.py --address-space-gib 12
```

The checked attempted guests are lz4-decode, sha256, keccak-f1600, sha256-merkle-path, erc20-transfer-from, erc20-mixed-block and evm-erc20-transfer. Return code -6 and the allocation error are failures, never passes.

The next exact closure is 56 accepted proofs (seven guests * eight published seeds), with unchanged guest bytes/addresses/SP, their output bytes equal to the existing QEMU rows, changed-input/output rejection and saved proof/verifier/public artifacts. Root may admit a sufficiently larger **sandbox** and increase the script's explicit address-space cap; actual full peak remains UNKNOWN. A different permitted prover backend could reduce field-table memory while preserving the same RV64 semantics. The worker also tested pinned Jolt's Akita fp128 backend. It produced a verified proof of the unchanged Fibonacci control (91,395 bytes), then failed on the unchanged LZ4 high-stack guest with `memory allocation of 8589934592 bytes failed` under a 14 GiB address-space cap. Peak child RSS was 8,460,352 KiB. This lower-field-width route still did not yield a high-stack proof; its exact commands and logs are in [jolt-akita-attempts.json](../../../references/rv64/evidence/jolt-akita-attempts.json). Moving the guest stack or rewriting guest instructions would not close the gap. No host/GTR execution or other subscription seat is used.
