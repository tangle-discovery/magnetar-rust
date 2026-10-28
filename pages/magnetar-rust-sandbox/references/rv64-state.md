---
kind: process
---
# RV64 external reference state

2026-10-28 00:54 UTC. Worker branch `runs/magnetar-rust-sandbox-20261028a/sandbox-52b14601be72`; base 9a945f6. No descendants; allocated sandbox only. Root's source finding confirmed: `scripts/referee/rvref.py`, `crates/mvm/tests/refvm.rs` are local ISA implementations; no existing Spike/QEMU/Jolt/SP1 comparison artifacts were found.

Field: zero-knowledge proof engineering. Expert method: pin whole-ELF digests, execute the original instruction bytes with an independently maintained engine, test custom ECALL register preservation and boundary inputs, and distinguish execution from proving. Primary sources: delivered `guests/*.elf`, `crates/mvm/src/interp.rs`, QEMU source at v10.1.2 (commit ccaea6b2656ec6eab966585f7b16438208f98de7), Jolt v0.3.0-alpha (5101ad2143039de6f279613810414c3d071d1f8f), and current Jolt HEAD pinned when fetched. Rival: agreement from local ISA models or unsupported ABI instrumentation would not establish an external-engine comparison. Decisive artifact: per-ELF/per-seed outputs and actual externally verified proof receipts, with executable argv and hashes. Pass: all 15 guests agree; any unrun, unsupported or unproved case stays UNKNOWN. Hidden check inputs are unavailable in this worker.

```text
Run pinned QEMU or Spike and pinned RV64 Jolt/SP1 on the unchanged delivered guests with the same 32-byte inputs as Magnetar. An ABI bridge may initialize memory/registers and translate the custom ECALL interface without replacing instruction semantics. Publish exact source and adapter identities, all outputs and comparison verdicts, boundary tests, costs, proof verification and truthful coverage. Preserve the check; execution without a verified proof leaves reference-second-zkvm partial.
```

Active: user-scoped Rust installed in `/home/agent/.cargo` and `.rustup`; protected cache and missing sccache avoided with `env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER`. Building pinned upstream QEMU with locally extracted Debian development headers (system glib runtime exists). Fetching current Jolt because v0.3.0-alpha's ECALL proof does not support the required ABI directly. No comparison or proof claimed yet.

Sources/build errors and stdout are under `references/rv64/evidence/`; upstream source/cache directories are ignored, reproducible by pinned fetch. Next: run first QEMU comparison, then test faithful Jolt loading/trap support and prove if supported. Claim status: reference-rv64i UNKNOWN; reference-second-zkvm UNKNOWN.
