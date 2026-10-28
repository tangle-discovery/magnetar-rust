---
kind: result
evidence_artifacts: ["references/rv64/evidence/qemu-comparison.json", "references/rv64/evidence/jolt-execute-comparison.json", "references/rv64/evidence/jolt-prove-comparison.json", "references/rv64/evidence/jolt-independent-reverification.json", "references/rv64/evidence/jolt-memory-attempts.json", "references/rv64/audit_evidence.py"]
rerun_command: ["python3", "references/rv64/audit_evidence.py", "--self-test", "--reverify"]
rerun_expect: "REFERENCE_AUDIT qemu=120/120 jolt_execute=120/120 jolt_proved=64/120 abi_proved=8/8 high_stack_proofs=UNKNOWN"
---
# Measured external RV64 comparison

Both external engines match Magnetar on all 120 published guest/input cases. RV64 Jolt also produced 64 verified workload proofs and eight verified ABI proofs. Its seven high-stack guests still lack proofs; the required second-zkVM claim remains partial.

The guest ELFs are unchanged from delivered base `9a945f6`. QEMU is pinned at `ccaea6b2656ec6eab966585f7b16438208f98de7`; Jolt at `8800b6ed9aff48f365efa15729f53261d6514f82`. [Exact adapters](rv64-adapters.md) explain the byte-preserving ELF envelope, custom ECALLs, RAM-base/final-memory format conversion, output padding and scope limits. No own ISA model is counted as an external engine.

| Guest | QEMU execution | Jolt execution | Jolt workload proofs |
|---|---:|---:|---:|
| fibonacci | 8/8 | 8/8 | 8/8 |
| hot-cell-increment | 8/8 | 8/8 | 8/8 |
| stream-copy | 8/8 | 8/8 | 8/8 |
| pointer-chase | 8/8 | 8/8 | 8/8 |
| binary-search | 8/8 | 8/8 | 8/8 |
| radix-sort-u64 | 8/8 | 8/8 | 8/8 |
| lz4-decode | 8/8 | 8/8 | 0/8 |
| varint-decode | 8/8 | 8/8 | 8/8 |
| sha256 | 8/8 | 8/8 | 0/8 |
| keccak-f1600 | 8/8 | 8/8 | 0/8 |
| sha256-merkle-path | 8/8 | 8/8 | 0/8 |
| erc20-transfer | 8/8 | 8/8 | 8/8 |
| erc20-transfer-from | 8/8 | 8/8 | 0/8 |
| erc20-mixed-block | 8/8 | 8/8 | 0/8 |
| evm-erc20-transfer | 8/8 | 8/8 | 0/8 |

Each case uses a 32-byte seed: zero, ff, ascending, descending, repeated signed-boundary words, or one of two fixed SHA-256-derived seeds. These are published boundary/regression cases; fresh hidden check inputs were not available. The Magnetar column invokes its actual executor, not the fixed hidden check's interpreter.

The [full output CSV](../../../references/rv64/evidence/combined-comparison.csv) carries original ELF SHA-256, seed, engine commits, both engine outputs, Magnetar output, equality and proof coverage. [QEMU JSON](../../../references/rv64/evidence/qemu-comparison.json), [Jolt execution JSON](../../../references/rv64/evidence/jolt-execute-comparison.json) and [Jolt proof JSON](../../../references/rv64/evidence/jolt-prove-comparison.json) pin actual argv and artifact identities. Every workload proof includes saved proof/verifier/public bytes. The [independent verification receipt](../../../references/rv64/evidence/jolt-independent-reverification.json) reruns upstream cryptographic verification on all 72 saved proofs, checks changed input/output rejection and rejects an actually corrupted proof. The [audit script](../../../references/rv64/audit_evidence.py) also rejects missing rows, wrong output and NaN costs.

On the allocated AMD EPYC-Genoa sandbox (8 CPU quota, 16 GiB memory limit), the complete QEMU comparison took 7.97 s and 2.35 child CPU s, with 37760 KiB largest-child RSS. The clean Jolt execution run took 267.57 s and 265.67 child CPU s, with 4205204 KiB largest-child RSS. Its full 32-bit RAM allocation dominates execution cost.

The 64-case Dory proving/verification harness took 98.00 s and 229.75 child CPU s, with 48532 KiB largest-child RSS. Prover-call time summed to 58.14 s; honest verification-call time to 7.82 s. Proof sizes were 63444–68164 bytes. These are external-reference test costs, not Magnetar performance or paper-scale benchmarks. Financial cost is UNKNOWN.

The [seven failed high-stack proving attempts](../../../references/rv64/evidence/jolt-memory-attempts.json) report exact allocator errors and the 12 GiB process address-space cap. [The blocker analysis](rv64-high-stack-blocker.md) distinguishes this resource limit from impossibility. The [root gap proposals](rv64-gap-closures.md) specify the remaining 56 accepted proofs and unavailable hidden-input comparison without altering a check or reducing its bar.

Rerun: `python3 references/rv64/audit_evidence.py --self-test --reverify`. Build/setup and all engine commands are in [the reference README](../../../references/rv64/README.md). Sources and binaries are pinned in [sources.json](../../../references/rv64/evidence/sources.json); adapters have one-fence code mirrors under [artifacts](artifacts/).

A second Jolt backend was also tested: Akita fp128 produced a verified 91,395-byte Fibonacci control proof, then its full-RAM LZ4 proving attempt failed on an 8 GiB allocation under a 14 GiB address-space cap. This does not increase distinct guest/input proof coverage. Exact results are in [jolt-akita-attempts.json](../../../references/rv64/evidence/jolt-akita-attempts.json).
