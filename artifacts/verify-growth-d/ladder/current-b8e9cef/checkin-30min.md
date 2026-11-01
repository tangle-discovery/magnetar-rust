---
kind: process
---
# 30-minute durable check-in — current-source ladder d

Current-source true-trace verifier growth: UNKNOWN until both honest and rejection receipts complete.

Checkpoint prepared 2026-11-01T11:30:02.445210+00:00. Native session started2026-11-01T10:59:16Z. Code/evidence step8f3bab0bc2fec284f3e6ebbfd61212ce03326f62 pushed only to refs/disco/magnetar-rust-sandbox-20261101d/sandbox-ba34b4fbd79c. Protocol sourceb8e9cefd5ce1e19292b0fddebd61926eec734092; crates tree4d9305f3add6a6067c7bc882bf409329feeb8e73. No production changes or protocol tuning.

|log2 requested=T|retired|halted rows|proof bytes|VK bytes|median native wall ms|CPU ms|RSS KiB|honest/rejection|
|---|---|---|---|---|---|---|---|---|
|12|4091|5|667636|155|44.073|39.891|15204|PASS/PASS|
|14|16382|2|739284|155|38.800|38.509|15452|PASS/PASS|
|16|65532|4|879988|155|39.185|38.940|15848|PASS/PASS|
|18|262142|2|1124372|155|42.051|41.269|16908|PASS/PASS|
|20|1048572|4|UNKNOWN|UNKNOWN|UNKNOWN|UNKNOWN|UNKNOWN|UNKNOWN/UNKNOWN|

Each measured rung has one excluded warmup and three separate measured native verifier trials. CPU/RSS come from wait4 of a child forked from a native launcher after Landlock confinement; outer Python-launched wall/CPU/RSS are separately retained. Additional internal repeat4 reports wall only. QEMU10.0.13 cpu=rv64i agrees for all five ELFs; native microtrace counts and an independent integer recurrence agree. All four modified-proof/public/key/request probes exit1 with a cryptographic REJECT, and each verifier process inherits kernel read denial of the original program, confirmed by EACCES canary. Process directory contains only proof/key/public variants. Proof-byte ratios1.107316,1.190325,1.277713 for adjacent4x committed trace steps; final4x stepUNKNOWN. Whole256x verifier barUNKNOWN. Full-system security0,target120, required regimes remain open.

Buildrelease/offline/lockedPASS; selfcheck14PASS/0FAIL/0SKIP; explicit binding--help inspected and seed/out supplied, native bindingPASS; FIPS34PASS. Selfcheck uses short halted scale probes and contributes no genuine ladder row. Check.py accepts the four receipts and rejects10degraded canaries. Binary packet restore checks46files at archiveSHA256a4f1157e3cfe2026231c4d11a19c42c3f7f19a36b188ed45ee0d15f3872dcaf6.

Exact e20 owner/input request: sourceb8e9cef, seed6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01, ELF18f9243ff1e35dc53c39b0c0ae0956b7757ed8bb434a464abd81e5fa8799f6cc, SCALE_ITERS209709, output7316824b2a5a3330. Frozen proverfafc14efd6bb14af31f3fd85c1a7eeb3f0b3d6ac28a28396d18cc1be6683fe15; verifier46e772952048b16c9f1579a0825da2bb9d3a703afc6c6860f9ef495e11a4cd1b. No genuine e20 proving started. Earlier fcb/2df owner/proof is historical and cannot settle this source. Root/prover must settle reuse or authorize a single owner. Next eligible native test after settlement: run_ladder.py --points20 --ownership-receipt<exact owner JSON>, or import and check a matching proof with source/input/ELF provenance.

Publication status: the main ladder page was successfully updated by CAS while preserving predecessor evidence. The new256-page source/text evidence proposal is pending knowledge_record#7. A9.94MB/17-page binary proposal and a1.80MB/3-page proposal returned immediate HTTP502. A600KB single-page proposal was admitted as knowledge_record#9 and remains pending; never resend pending calls. Own knowledge_resolve#8 failed after120s behind my256-page writer (pid338326,drew-GTR-Pro, since11:19:15Z, holding368s) and five queued writers. report_blocked relayed exact error; coordinator admitted retry as pending knowledge_resolve#10, so stable retrieval remainsUNKNOWN. No acknowledgement of artifact publication has yet been observed. Keep archival bytes in Git and Knowledge proposals; do not mistake pending status for acceptance. Next tool test: drain own journal for receipts#7/#9/#10; publish remaining pages only after observing outcome, using <=600KB requests. No worker polling.

Rerun: python3 artifacts/verify-growth-d/ladder/current-b8e9cef/check.py --calibrate
Expected: RECEIPT_RULER_CALIBRATION_PASS good=1 degraded_rejected=10; LADDER_RECEIPTS_CHECK_PASS completed=4/5 verdict=UNKNOWN.

This deadline is a check-in. Continue publication recovery and the next viable e20 route when ownership is settled.
