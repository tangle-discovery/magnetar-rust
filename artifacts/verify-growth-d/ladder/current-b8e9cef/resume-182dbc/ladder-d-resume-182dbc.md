---
kind: evidence
---
The frozen b8e9cef native verifier ladder meets the measured growth targets. Root can integrate this evidence while retaining the open protocol and soundness gaps. Established full-system security remains0 bits. Knowledge publication and the canonical page update await terminal receipts.

The required pending-state literal was: "Current-source true-trace verifier growth: UNKNOWN until both honest and rejection receipts complete." That condition is now met by five complete native honest/rejection receipts; this does not settle whole-system security or the withheld check.

Verifier median wall growth is 1.697304605x over256x committed T; retired instructions grow 256.311904180x. All four adjacent proof-byte ratios pass <=2x:1.107316,1.190325,1.277713,0.988474. Each key is155 bytes, below4096. These are scale-parameterized Fibonacci diagnostics, separate from the commissioned4096-cycle guest gate.

|log2 T|retired|halted|proof B|VK B|wall ms|CPU ms|RSS KiB|
|---|---|---|---|---|---|---|---|
|12|4091|5|667636|155|38.995|38.607|15360|
|14|16382|2|739284|155|56.860|56.370|15464|
|16|65532|4|879988|155|62.385|62.045|15952|
|18|262142|2|1124372|155|60.678|60.374|16896|
|20|1048572|4|1111412|155|66.187|66.075|16716|

All rows use native session01a196f4-fdb9-7572-b49c-93836e98373f, hostname8495f221cd96, configured Sandbox suffix sandbox-182dbc04412a, AMD EPYC-Genoa, cpu.max800000/100000, memory.max17179869184, affinity0-11. The full effective materialization receipt remains UNKNOWN. Prior host6997659215a4/session01a196c3-7d7f-7573-83ff-508460f59712 measurements remain separately retained; there is no timing splice or normalization.

Each honest case and each modified-proof/output/key/request case has one warmup and three native trials. All105 measured verifier processes confirm kernel EACCES on the original program under LandlockABI4. Native wait4 reports child wall/CPU/RSS; outer Python measurements and internal-repeat wall timings remain separate. Minimum occupancy is4091/4096=99.8779%; e20 has1048572 retired,4 halted rows, T1048576,99.9996% occupancy.

The exact authorized e20 proof launched once and finished:513.031300s wall,1838.276175s CPU,6841836KiB peak RSS,1111412 proof bytes. Prover SHA256fafc14efd6bb14af31f3fd85c1a7eeb3f0b3d6ac28a28396d18cc1be6683fe15; verifier46e772952048b16c9f1579a0825da2bb9d3a703afc6c6860f9ef495e11a4cd1b. ELF18f9243ff1e35dc53c39b0c0ae0956b7757ed8bb434a464abd81e5fa8799f6cc and seed6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01 match ownership. Subsequent collection used --verify-only. Lower proof bytes were retained from checked handoff5eaa270a; their proving measurements remain labelled as prior hardware.

Offline locked release build reproduced the frozen binaries. Selfcheck14PASS/0FAIL/0SKIP; native current-binding PASS; FIPS34/34; independent QEMU10.0.13 rv64i output agrees on every exact ELF. The receipt checker rejects15 degraded controls, including mixed environments/sessions and missing rejection trials. A separate replay parses all105 raw native logs and rejects a missing raw log.

Checked native evidence commit c4ccd6d372863e0fadaff206558af0b60fd3fe3b, restricted ref refs/disco/magnetar-rust-sandbox-20261101d/sandbox-182dbc04412a. Protocol source b8e9cefd5ce1e19292b0fddebd61926eec734092; crates tree4d9305f3add6a6067c7bc882bf409329feeb8e73. No production protocol or parameter changes.

Rerun from the checked repo: `python3 artifacts/verify-growth-d/ladder/current-b8e9cef/check.py --calibrate`; expect `degraded_rejected=15` and `completed=5/5 verdict=COMPLETE`. Then `python3 artifacts/verify-growth-d/ladder/current-b8e9cef/resume-182dbc/recheck.py`; expect `CURRENT_LADDER_REPLAY_PASS honest=5 rejection=20 native_logs=105`.

[Exact compressed receipts and raw logs](../../artifacts/verify-growth-d/ladder/current-b8e9cef/resume-182dbc/final-evidence.json.gz.b64.md), [replay code](../../artifacts/verify-growth-d/ladder/current-b8e9cef/resume-182dbc/recheck.py.md), [packet hashes](../../artifacts/verify-growth-d/ladder/current-b8e9cef/resume-182dbc/packet-manifest.json.md), [publication blocker](../../artifacts/verify-growth-d/ladder/current-b8e9cef/resume-182dbc/knowledge-blocker.json.md).

Publication: own knowledge_record#1/#4 are pending, not failed and not repeated. Read#2 and resolve#3 failed after120s behind the retained256-page writer pid338326 on drew-GTR-Pro, holding since11:19:15Z. report_blocked admitted retry knowledge_resolve#5; its terminal result is pending. New receipts/code/e20 bytes use bounded new pages under resume-182dbc. The canonical ladder-d.md update requires its digest; no overwrite is attempted. Root must drain existing receipts and finish unsubmitted inherited base chunks after stable retrieval returns. Native ladder completion and publication settlement are separate.
