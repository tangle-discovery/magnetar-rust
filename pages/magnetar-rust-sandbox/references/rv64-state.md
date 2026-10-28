---
kind: process
---
# Recoverable RV64 reference state

Updated 2026-10-28 01:34 UTC. Worker `sandbox-52b14601be72`, branch `runs/magnetar-rust-sandbox-20261028a/sandbox-52b14601be72`, pushed only through configured `refs/disco/magnetar-rust-sandbox-20261028a/sandbox-52b14601be72`. Allocated sandbox only, no descendants, no host/GTR execution, no other subscription seats. Production base `9a945f6`; check, manifest, all delivered guests, production crates, root handoff and gaps are unchanged.

## Checked result

- QEMU upstream `ccaea6b2656ec6eab966585f7b16438208f98de7`: **120/120 output matches**, all 15 delivered guests * eight published seeds, plus eight ABI boundary cases. First actual comparison was recorded within approximately six minutes of starting; complete 120-case comparison and first pushed evidence were available well within 45 minutes.
- RV64 Jolt upstream `8800b6ed9aff48f365efa15729f53261d6514f82`: **120/120 output matches**, from an immutable SHA-addressed host binary. **64/64 workload proofs accepted**, eight guests * eight seeds. **8/8 ABI proofs accepted**. Standalone upstream verifier rechecked all **72/72 saved proof bytes**, rejected changed input/output and a corrupted proof. The audit rejects missing rows, wrong output and NaN costs.
- **Required second-zkVM claim remains PARTIAL.** Seven high-stack guests still need 56 proofs. Actual zero-seed Dory proving attempts for all seven ran correctly then failed on a **17179869184-byte allocation**, under a recorded 12 GiB address-space cap in this 16 GiB sandbox. Emulator agreement is not counted as proof.
- Hidden check inputs and the fixed check's interpreter were unavailable. QEMU comparison is against Magnetar's actual executor; no own interpreter is counted as the external reference. Arbitrary Harvard/generated-ELF ABI compatibility is not established.

The [result page](rv64-results.md), [exact adapter description](rv64-adapters.md), [resource blocker](rv64-high-stack-blocker.md), and [root gap proposals](rv64-gap-closures.md) carry scope and closure requirements. Every source adapter has one fenced code page under [artifacts](artifacts/), alongside real runnable files in `references/rv64/`.

## Recover and rerun

From the repo root, `python3 references/rv64/bootstrap.py` builds the pinned engines using user-local Rust 1.99.1, checksum-pinned packages and no sudo. This CLI completed successfully; [actual argv](../../../references/rv64/evidence/bootstrap-commands.jsonl) and [source identities](../../../references/rv64/evidence/sources.json) are committed. It avoids the protected Cargo cache and missing sccache with `/home/agent/.cargo`, `.rustup` and unset wrappers. External source/build caches are ignored and recoverable by commit.

`python3 references/rv64/audit_evidence.py --self-test --reverify` prints:

```text
RULER_REJECTS missing_row wrong_output nan_cost
JOLT_CRYPTO_REVERIFY 72/72 corrupted_proof_rejected
REFERENCE_AUDIT qemu=120/120 jolt_execute=120/120 jolt_proved=64/120 abi_proved=8/8 high_stack_proofs=UNKNOWN
```

The [README](../../../references/rv64/README.md) lists actual execution/proving commands. Workload proofs, deduplicated verifier preprocessing, public instances, outputs, exact CLI argv, hashes and cost receipts are under `references/rv64/evidence/`. Full comparison costs: QEMU 7.97 s; Jolt execution 267.57 s (~4 GiB largest child RSS); 64-case Dory proving/verification harness 98.00 s (48,532 KiB largest child RSS). Hardware: AMD EPYC-Genoa, 8 CPU quota, 16 GiB cgroup memory limit. Financial cost UNKNOWN; no paper-scale speed claim.

## Additional route checked

Pinned Jolt's Akita fp128 backend built successfully in 4m49s. `python3 references/rv64/jolt_akita_attempt.py` proved/verified the same delivered Fibonacci zero-seed case (91,395-byte proof; 0.309 s prove, 0.012 s verify), including changed-input/output rejection and standalone saved-byte verification. The unchanged high-stack LZ4 case then failed with `memory allocation of 8589934592 bytes failed` under a 14 GiB address-space limit; peak child RSS 8,460,352 KiB. Exact source/binary hashes, commands and errors are in `references/rv64/evidence/jolt-akita-attempts.json`. This supplies no additional distinct workload proof coverage. The remaining 56 cases stay UNKNOWN.

`python3 references/rv64/bootstrap.py --akita` builds this additional source-pinned route. No long experiment is presently credited as pending success. Root may resume with the state and committed evidence; a sufficiently larger admitted sandbox or a validated upstream sparse-RAM prover is still needed.

## Approach ledger

| Route | Observed result | Decision |
|---|---|---|
| Incumbent scan | Only local `refvm.rs`/`rvref.py`; no external-engine artifacts | Build independent evidence |
| Pinned QEMU + debugger ECALL bridge | 120/120 outputs; ABI probes pass | Retain; generated Harvard-code reads out of scope |
| QEMU zero RAM at guest address 0 | Initial EPERM; fixed nonzero process guest base succeeds | Keep failed log and corrected argv |
| Jolt v0.3.0-alpha source | Old ECALL proof path unsuitable for native trap bridge | Pin current RV64/M-mode upstream instead |
| Current Jolt direct original ELF | Exit 101, no section loading at 0x10000 | Add byte-preserving metadata/runtime envelope |
| Wide/compact Jolt envelopes before offset conversion | Correct execution, Stage4 proof failure | Diagnosed tracer-relative/witness-absolute ambiguity |
| Explicit final-memory address conversion | 64 workload +8 ABI proofs accepted | Retain; no instruction/constraint changes |
| Dory full-RAM high stack | Seven correct executions, seven 16 GiB allocation failures | Required proof coverage stays open |
| SP1 fallback source `a094cb0...` | t0 selector/result ABI, incompatible with guest a7/a0 ABI | No SP1 execution/proof credit |
| Akita fp128 backend | Fibonacci proof verifies; high-stack LZ4 fails on 8 GiB allocation | Retain control and blocker; no extra workload coverage |

No root gap or check was relaxed. Root must still obtain the remaining verified proofs and any required hidden-input comparison.
