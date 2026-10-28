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

## First real comparison — 00:56 UTC

`python3 references/rv64/qemu_compare.py` prints `QEMU_AGREE 120/120 guests=15`. All 15 original delivered ELF digests were preserved in executable-permission copies; eight deterministic 32-byte seeds include zero, ff, ascending/descending bytes and signed-word boundaries. Output bytes agree with the actual `mvm::interp::run` used by Magnetar (base 9a945f6). This closes this worker's visible-input execution comparison, not fresh hidden-input coverage. Machine-readable results, original digests, exact QEMU argv, per-call registers and Magnetar argv/output are in `references/rv64/evidence/qemu-comparison.json`.

QEMU at upstream ccaea6b2656ec6eab966585f7b16438208f98de7 has the explicit loader-only `references/rv64/qemu-loader.patch`: opt-in zero RAM at [0x10000,2^32), no CPU/TCG changes. The debugger adapter initializes all integer registers and pc, uses QEMU hardware breakpoints at ECALL, translates only the specified I/O effects and advances pc over that handled ECALL. Other RV64I instructions execute in QEMU. Limit: this delivered-suite route does not reproduce Harvard data reads from code addresses or the lowest 64 KiB zero RAM, and does not independently measure retired cycles; do not generalize it to arbitrary hidden ELFs. Custom ABI boundary probes remain pending.

Current Jolt is pinned at 8800b6ed9aff48f365efa15729f53261d6514f82, build succeeded using its locked dependencies from outside the parent Cargo vendor configuration. Direct original ELF run failed: `jolt-emu guests/fibonacci.elf` exits 101 with `Failed to decode instruction: word=0xffffffff, address=0x10000`. Source confirms section-only loading and a 0x80000000 RAM base. A byte-preserving ABI envelope with original guest instructions at their original addresses, native M-mode ECALL trap code, and a consistent lower RAM-base configuration is being tested. No Jolt execution/proof success is claimed yet.
