---
kind: "result"
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/knowledge_rerun.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/replay.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/vm_events.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/guest-images.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/current-kinds.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/current-leaves.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/design-schedules.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/controls.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source-anchors.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/knowledge-replay.log.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/contract.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/abi.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/decode.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/elf.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/interp.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/lib.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/micro.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/rom.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/sha256.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/source/virt.rs.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; p=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/knowledge_rerun.py.md'); s=p.read_text().split('```python\\n',1)[1].rsplit('```',1)[0]; exec(compile(s,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})"]
rerun_expect: "KNOWLEDGE SOURCE REPLAY PASS; immutable fenced source and ELF images only"
---
# PublicIO consumer: host controls pass; production reduction remains DESIGN

Root/prover can use the [exact consumer contract](../artifacts/proof-size-d/tape-consumer/contract.md) and [factor schedules](../artifacts/proof-size-d/tape-consumer/design-schedules.json.md) to implement the small public byte table without losing execution binding. Input reads allow repeated/backward offsets; output writes require a no-wrap prefix counter ending at the exact public length. Every virtual evaluation needs an explicit common-G or public-evaluation discharge.

The source-replayable diagnostic accepts **16 honest streams**, rejects **240 malformed event/end controls**, and faults **four invalid ECALL programs**. It covers all15 delivered guests plus one edge guest, seed00..1f, **68 reads +109 writes =177 events**. Each run requests65536 padded virtual rows; actual retirement counts are recorded separately. This is host relation evidence, with **production authentication UNPROVEN**. It supplies no proof-size/speed gain, strict4096 fit or full ABI certificate. Complete established security remains0, target120; required gaps and dispute c309bb08b9af remain open.

The [contract](../artifacts/proof-size-d/tape-consumer/contract.md) specifies flags, full64-bit input offsets, length/range/byte-bit checks, lane masking, output order/counters/boundaries, exact Tape69/alloc128 claim consumption, lookup identity, factor positions, degree schedules, public successor MLE and all required semantic leaf families. It distinguishes current source from proposed construction. No production publicIO redesign source is available in this materialization; agreement and implementation belong to root/prover. Numeric new component IDs remain unallocated.

Current compatibility hazards are source-bound: `Tape` is direct/pinned code15; input ECIN is constrained even off read rows; current sc_verify does not authenticate Derived finals. The proposed affine match factor must be explicitly closed as 1+rho_q+A_final and return the address claim to common G. Simply labelling it Derived leaves a gap. Current tape source emits **56 Base occurrences +5 direct checks =61 commitment-claim occurrences**, plus **114 independently checked public finals**, at n20/a3. The [complete occurrence map](../artifacts/proof-size-d/tape-consumer/current-leaves.json.md) preserves every component and point permutation, including duplicates. The scan stage and all other proof components remain separate.

Per lookup, the proposed schedule order is b[3],q[a],j[3],t[n], with degrees [2]*3,[2]*a,[a+2]*(n+3). Its sumcheck-only numerator is6+2a+(a+2)(n+3):127 for output n20/a3 and177 for input n20/a5, over2^256 conditional on full-field independent coins and bound polynomials. Local constraints, counter successor, batching, PCS and NI costs are separate. The [20 schedule fixtures](../artifacts/proof-size-d/tape-consumer/design-schedules.json.md) are DESIGN arithmetic, not a composed knowledge certificate. Ledger must price the implemented source. Bytes gets explicit family names/dimensions and the exact old aux bit sum; no codec saving is claimed.

Each honest stream rejects15 controls: missing, duplicate, reordered, changed byte, changed byte with matching bit packing, direction, length, offset, non-Boolean flag, non-Boolean byte bit, byte256, prefix counter, post-halt event, final counter and public length. Edge reads cover0/24/31/32/33/u64::MAX/8/0 and writes lengths1..8. Four generated ELF faults cover write0/write9/syscall4/nonzero exit. VM micro-execution agrees with the separate plain instruction interpreter on outputs and retired counts. The execution anchor is trusted only inside this diagnostic; a production verifier must authenticate it through W, consumers and G.

Native source starts at017746a9ffdcb19e0018a2963940618de987879d; all production files remain unchanged. Receipt source hashes bind Rust1.90.0/LLVM20.1.8, the actual adapter binary, ELF hashes, seed, argv, AMD EPYC-Genoa hardware and cgroup quota. Native box sandbox-7b0b05739945 is observed from its configured branch; a separate provisioning receipt was not exposed. Exact codex/openai/gpt-6.1-sol/xhigh/subscription profile is mounted/declared. No descendants or fleet monitoring. Prior terminal target442edfac066b3a0321770fbd220f60770e9b51fd and prior native counts are retained without rerun. Root-reported tape416.35CPU seconds/e20 and paper whole1.591512 remain attributed numbers without a new receipt binding here.

The fenced-source recheck was executed from a local Knowledge-store mirror and reproduced all counts, the literal current factor-kind extraction and all20 degree schedules. It reconstructs VM source and ELF bytes from the listed pages in an isolated temporary directory; no Git/network is required for this recheck. The Rust compiler is a prerequisite, selected by CONSUMER_RUSTC if its default path differs. No production proof runs. The outside production pass line remains OPEN until honest/rejection proof controls and all implementation leaf discharges pass independent review.

Checked commits: c25455ea0635d49609e3c2a929f300a2e59411e5 (early DESIGN), f3a99165 (VM controls), with final contract/geometry/push receipt to follow. All pushes use the configured restricted ref refs/disco/magnetar-rust-sandbox-20261101d/sandbox-7b0b05739945. Git author identity was missing initially; using the existing Codex identity locally repaired it. Exact errors and pending Knowledge receipts are retained in process-errors.json; pending calls were never duplicated.

Evidence files:

- [knowledge_rerun.py](../artifacts/proof-size-d/tape-consumer/knowledge_rerun.py.md)
- [replay.py](../artifacts/proof-size-d/tape-consumer/replay.py.md)
- [vm_events.rs](../artifacts/proof-size-d/tape-consumer/vm_events.rs.md)
- [guest-images.json](../artifacts/proof-size-d/tape-consumer/guest-images.json.md)
- [current-kinds.rs](../artifacts/proof-size-d/tape-consumer/current-kinds.rs.md)
- [current-leaves.json](../artifacts/proof-size-d/tape-consumer/current-leaves.json.md)
- [design-schedules.json](../artifacts/proof-size-d/tape-consumer/design-schedules.json.md)
- [receipt.json](../artifacts/proof-size-d/tape-consumer/receipt.json.md)
- [controls.json](../artifacts/proof-size-d/tape-consumer/controls.json.md)
- [source-anchors.json](../artifacts/proof-size-d/tape-consumer/source-anchors.json.md)
- [knowledge-replay.log](../artifacts/proof-size-d/tape-consumer/knowledge-replay.log.md)
- [contract.md](../artifacts/proof-size-d/tape-consumer/contract.md)
- [source/abi.rs](../artifacts/proof-size-d/tape-consumer/source/abi.rs.md)
- [source/decode.rs](../artifacts/proof-size-d/tape-consumer/source/decode.rs.md)
- [source/elf.rs](../artifacts/proof-size-d/tape-consumer/source/elf.rs.md)
- [source/interp.rs](../artifacts/proof-size-d/tape-consumer/source/interp.rs.md)
- [source/lib.rs](../artifacts/proof-size-d/tape-consumer/source/lib.rs.md)
- [source/micro.rs](../artifacts/proof-size-d/tape-consumer/source/micro.rs.md)
- [source/rom.rs](../artifacts/proof-size-d/tape-consumer/source/rom.rs.md)
- [source/sha256.rs](../artifacts/proof-size-d/tape-consumer/source/sha256.rs.md)
- [source/virt.rs](../artifacts/proof-size-d/tape-consumer/source/virt.rs.md)
