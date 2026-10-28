# External RV64 reference evidence

The delivered guest ELFs are unchanged from Magnetar `9a945f6`. QEMU 10.1.2 executes all 15 guests on eight seeds (120 comparisons). Pinned RV64 Jolt executes the same 120 cases and produces verified Dory proofs for 64 cases across eight guests. The seven high-stack guests still lack verified proofs: their actual proving attempts request a 16 GiB allocation and fail in this 16 GiB sandbox. **The second-zkVM claim remains partial.**

See [recoverable state](../../pages/magnetar-rust-sandbox/references/rv64-state.md), [results](../../pages/magnetar-rust-sandbox/references/rv64-results.md), and [adapter details](../../pages/magnetar-rust-sandbox/references/rv64-adapters.md).

## Reproduce

Use user-local Rust 1.99.1 in `/home/agent/.cargo` and `/home/agent/.rustup`. The bootstrap checks its version, downloads checksum-pinned Debian packages into this workspace, fetches exact upstream commits, applies the explicit loader/address-base adapters, and builds from outside the parent Cargo vendor configuration where necessary. It never uses sudo. The measured bootstrap completed successfully; exact executed argv are in [bootstrap-commands.jsonl](evidence/bootstrap-commands.jsonl).

```sh
python3 references/rv64/bootstrap.py
python3 references/rv64/qemu_compare.py
python3 references/rv64/abi_probe.py
python3 references/rv64/jolt_compare.py --mode execute --stack-policy full
python3 references/rv64/jolt_compare.py --mode prove --stack-policy skip
python3 references/rv64/jolt_memory_attempts.py
python3 references/rv64/jolt_abi_probe.py
python3 references/rv64/audit_evidence.py --self-test --reverify
```

The last command checks all original ELF identities, exact case sets, outputs, adapter envelopes and artifact hashes; reruns the upstream Jolt verifier on all 64 workload proofs and eight ABI proofs; checks changed input/output rejection and an actually corrupted proof; and rejects missing rows, wrong outputs and NaN costs. It does not turn the 56 missing high-stack proofs into passes.

`--stack-policy full` allocates the specified 32-bit RAM for the seven stack-using guests. The proof-attempt script applies a 12 GiB address-space limit to preserve the allocated 16 GiB sandbox and records that limit. Expected allocation failure is evidence of the resource blocker, never verification success. `--stack-policy skip` selects the eight explicitly listed smaller-memory guests; the audit requires their exact identities and eight seeds each.

Each guest has the same seeds: zero, ff, ascending/descending bytes, repeated u64 `0x8000000000000000` / `0x7fffffffffffffff`, and two SHA-256-derived fixed seeds. Fresh hidden check inputs and the check's own interpreter were not available. The comparator invokes Magnetar's actual `mvm::interp::run`; it is not an independent ISA reference. Independence comes from QEMU and Jolt.

Source commits, file digests, toolchain, package URLs/SHA-256 and binary identities are in [sources.json](evidence/sources.json). All adapters are ordinary files here, with exact one-fence code mirrors under [page artifacts](../../pages/magnetar-rust-sandbox/references/artifacts/). External source/build trees are ignored. Their code is not added to the main offline workspace and no check, manifest, guest ELF, production crate, root handoff or gaps file was changed.

The additional fp128 Akita attempt can be reproduced with `python3 references/rv64/bootstrap.py --akita` and `python3 references/rv64/jolt_akita_attempt.py`. Its Fibonacci control proof verifies, but its high-stack LZ4 attempt still fails on an 8 GiB allocation under a 14 GiB address-space cap. It closes none of the missing 56 proof cases.
