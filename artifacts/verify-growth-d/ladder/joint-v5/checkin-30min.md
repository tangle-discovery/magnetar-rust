---
kind: process
---
Current-source true-trace verifier growth: UNKNOWN until both honest and rejection receipts complete.

30-minute check-in; native/code work continues. The checkpoint commentary was recorded at the deadline. This durable local copy follows recovery from a stalled bulk Knowledge call. Four fresh jointPCS-v5 rungs are complete; e20 is unlaunched pending the root's source-specific ownership/reuse decision. The fully decoded verification timer is UNKNOWN pending a root-owned public API. No fresh v4 proving occurred.

Checked code/evidence commit: `fac45d25f150f9ecc6275e1fa3286479a328b503`, pushed only to `refs/disco/magnetar-rust-sandbox-20261101d/sandbox-9a400ae69606`. Measured protocol source is `62beb81228ceee4b4e23e453912b254a4f4640a5`, crates tree `36f3fe2b8932ceaf181920702fc5c860c89d2282`. Root's pushed e16 identity independently matches all three native production binaries. Later root documentation changes do not change the measured source label.

The isolated Rust helper and all new code live under `benches/verify-growth-v5/`; root manifests, codecs, PCS/NI primitives and q/k/mu/security parameters were untouched. Input I/O precedes timers. Separate wall/process-CPU samples cover VK parse, public parse, envelope parse, full nested proof parse, and the existing encoded verifier API, each with one warmup plus three trials. No parsing subtraction or boundary-change speedup is claimed. Whole-process measurements remain a separate same-source table. RSS is a whole-process high-water mark. Tiny parser CPU durations include the process-clock instrumentation overhead.

Fresh e12/e14/e16/e18 proofs have 4091/16382/65532/262142 retired instructions and 5/2/4/2 halted rows. Honest acceptance plus wrong proof/public/key/request and v4-proof rejection pass at every completed rung. Raw replay checks 120 native logs and refuses a removed log. The helper receipt checker accepts known-good output and rejects 24 degraded variants. Release offline locked build, selfcheck14/14, current-binding, FIPS34/34 and independent QEMU on all five exact ELFs pass. Full-system established bits remain0; no protocol tuning or rigorous impossibility claim.

E20 proposed exact identity is in e20-proposal.json: seed6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01; ELF18f9243ff1e35dc53c39b0c0ae0956b7757ed8bb434a464abd81e5fa8799f6cc; prover d76adcd5be2d537ad1cd2f59e57cfc3b67a42581bc5e73c001e421737a4d01a7; verifier e039f822c73ac25ed67409e079c55a04ad0d1c59cf91b5f655b4cf187ab22ddd; 209709 iterations, T1048576, retired1048572, halted4, output7316824b2a5a3330. The old v4 authorization cannot authorize this source. No second proof is queued behind another profile.

Actual current checkpoint node:s3:s10; configured Sandbox branch suffix sandbox-9a400ae69606; hostname2d00ec7a3ef4; native provider session01a19755-081d-7f31-9c68-7c3f095d2105. The current effective materialization receipt is UNKNOWN. The mounted canonical profile requests Codex/openai/gpt-6.1-sol/xhigh/subscription. CPU AMD EPYC-Genoa, cpu.max800000/100000, memory.max17179869184, affinity0–15. Root alone monitors.

Terminal-v4 stays frozen at b8e9cefd5ce1e19292b0fddebd61926eec734092/evidence1dc3be4180a789766c34284ded2738703703e6f7, with parent independent receipt54fcc652e6da43a9fcbe6cd99db785dc8012cc9c. There is no mixed v4/v5 growth ratio.

Knowledge publication: initial page receipt knowledge_record#2 and v1 code/e20 proposal receipt knowledge_record#3 were returned as running. The v2 code plus complete packet was invoked as four disjoint proposals of bounded pages, total120pages, archive SHA25688d73a30b090286da9cc8de038d9bd18ef1a520f84a7ff9a70d52f1671796482. Those four RPCs returned no terminal acknowledgement during the wait; the waiting exec cell was terminated to resume code work. Admission/write status is UNKNOWN and requests were not retried. No running receipt was called failed and report_blocked was not invoked.

Rerun from the checked repository:

```sh
python3 benches/verify-growth-v5/packet.py restore --root artifacts/verify-growth-d/ladder/joint-v5/replay-check --encoded artifacts/verify-growth-d/ladder/joint-v5/encoded-lower-v2
python3 benches/verify-growth-v5/report.py --out artifacts/verify-growth-d/ladder/joint-v5/replay-check
```

Expected: V5_PACKET_RESTORE_PASS files=382; V5_RAW_REPLAY_PASS completed=4 missing=[20]. The growth verdict remains UNKNOWN. The next viable test is root-owned decoded API acceptance/rejection calibration or the matched e20 proof after a fresh root ownership decision.
