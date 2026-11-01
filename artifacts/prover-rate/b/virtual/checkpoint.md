---
kind: evidence
---
# Checked uncommitted virtual discharge patch

Root can apply the integration patch after importing consumer commit0aac4a7. The patch drains actual VS and stage virtual requests, packs only direct witness segments into early G, preserves exact source locations and sends all terminal witness/ROM/RAM0 claims into the canonical joint PCS. Production c3.rs remains unchanged in this leaf.

Checks: offline locked release;112mprove,132jointPCS,39Spartan and7focused consumer tests pass (one existing PCS test ignored); selfcheck14/14 with0skips; native honest proof and17substitution rejections; current adaptive-polynomial rejection; actual VS44honest/44changed-value controls across4guests; direct-G source-selection control. The native proof has1059queue steps and3727688bytes: a construction repair with a size cost, not a performance gain.

Established security_bits=0. Full interactive extraction and the NI theorem for the actual parent/child transcript remain UNKNOWN. Root must reconcile the explicitly inherited canonical PCS source02f274e1df31ea12564da80c41e1b078440b2a51 with the PCS owner's current interface before integrating. No closure of tape, whole-system security, execution-budget or historical referee gaps is asserted.

- [Exact integration patch](integration.patch.md), SHA256800746055a2c0612dc2d38a769e05e11a5624a63e8a7e6190d79dd3e1fee146f.
- [Full C3 source](code/crates/mprove/src/c3.rs.md), [queue](code/crates/mprove/src/virtual_queue.rs.md), [direct boundary](code/crates/mprove/src/pcs/virtual_boundary.rs.md).
- [Source/binary hashes](integration-source.json.md), [patch reapplication](patchcheck.json.md), [checked verdict](delivery-verdict.log.md), [test summary](test-summary.json.md).
- [Obligations and conditional discharge argument](OBLIGATIONS.md.md), [native rejections](native/rejections.json.md), [lossless proof/key/seed capsule](native-capsule/manifest.json.md).
- [Rerun](rerun.py.md): from the imported repository, `python3 artifacts/prover-rate/b/virtual/rerun.py --out <new-workspace-directory>`. This applies the exact patch to its fixed base, checks every source hash, builds offline and repeats native/library controls.

Runtime leafs0:s1, sandbox sandbox-92d5fe0215eb, host4273679bcbb0. Codex/openai/gpt-6.1-sol/xhigh/subscription is configured; actual invocation routing remains UNKNOWN. All canonical mounted bytes and the subscription example are preserved. No descendants or fleet observations were consumed. Native CPU/RSS/model cost were not measured and remain UNKNOWN.

Failed routes and corrections are preserved: missing Rust/PATH; missing probe seed; non-Clone transcript; PC bits versus address source; unavailable root isolated git object; legacy binding parser; omitted canonical preprocessing dependency. Knowledge record#2/read#3 returned RUNNING receipts rather than failures. Await the pageDigest before updating the earlier work page.
