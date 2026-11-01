---
kind: check
---
# Verify-growth b

Current f1b9fcf 2^20 verify growth = UNKNOWN; Keccak 5135 > 4096 remains open.

The delivered Keccak and Merkle ELFs reproduced independent full outputs on eight seeds each: zero/ff/sequential and five fresh seeds. The inherited corrected independent Python RV64I interpreter counted Keccak5135 and Merkle32651..32653 instructions. All16 cases remain unhalted at4096, halt at measured N and remain unhalted at N-1. A known-good3instruction halt calibrated count inclusivity; a deliberately changed output failed the independent model check. These are Python measurements; native/QEMU remeasurement and new guest improvements remain pending. No budget or ABI change. Script/evidence commit35d5a71 on disco sandbox-7f32f2389808.

Evidence: [script](../../artifacts/verify-growth/b/independent-python-count.py.md), [full ELF/seed/output/count receipt](../../artifacts/verify-growth/b/python-current/receipt.json.md), [seeds](../../artifacts/verify-growth/b/python-current/seeds.json.md), [degraded control](../../artifacts/verify-growth/b/python-degraded.json.md). Repo rerun: python3 artifacts/verify-growth/b/independent-python-count.py --out artifacts/verify-growth/b/python-replay --seeds artifacts/verify-growth/b/python-current/seeds.json. Expected: PYTHON_GUEST_CHECK_PASS cases=16 Keccak=5135 strict4096=False. This is not an impossibility certificate.

Three serialized Runtime registrations: s3:s0 ladder running; s3:s1 Keccak and s3:s2 Merkle queued on last observation. Profiles use codex/openai/gpt-6.1-sol/xhigh subscription and exact canonical skill/input bytes. Child native sandbox/action identities have not yet returned. Root requested admission repair and authorized this inspection. Observe and replay return only queued/runtime driver/events unavailable not-captured, without queue reason. A same-key continuation attempt reducing Keccak maxIterations180to16 failed before admission: resources.files[4].resource: environment sandbox-7f32f2389808: The sandbox host is restarting its agent; retry shortly. Coordinator replay remains pending as spawn_worker#11. Budget reservation is a hypothesis, not an established queue cause. Queued Merkle steer failed runtime-has-no-inbox despite steerable=true. Ladder steer was delivered requesting native receipt and no duplicate expensive e20 proof.

Keccak ELF SHA256=51b523bfde73757b1dea37583f87098f9d271945e41dd1ec01a791d07396bd2c. Merkle ELF SHA256=1dc05be5d1e49d0352b5caefe2852840eeaf08572f3030c935eb460b3b74baf5. Exact seed hex and full expected/observed output accompany every count in the receipt. Protocol/guest source diff against f1b9fcf remains empty.

The fixed mounted twolevel Merkle contract makes five standard SHA256 calls and directly seven padded compression blocks. Depth1..4 direct counts4,7,10,13 are arithmetic diagnostics, not universal instruction minima; padding stays intact. The earlier23415 candidate is not the delivered ELF and must be recovered/checked before integration.

Required regime/parameter gaps gate tuning. S149/rho1/8 and manifest established security0 stay fixed. Root owns c3.rs/build.py and NI ledger. Root rc1 gate6539be1 failed Keccak4096 on2026-11-01T05:10:25.859Z; acceptance remains open. Small binding controls and exactf1b9fcf e20 producer capsule remain pending. scripts/selfcheck.sh launches an e20 proof, so coordinate full execution rather than silently reporting a partial or duplicating expensive work.

Prior22a RouteA tensorbasis remains a measurementcandidate; preRouteA rc3=112c26573e242ca91f60ab1f885e1ca956c6faac. rc2hidden11.51x and rc4public15/15 do not settle fullgrowth. Canonical skill/rewrite and failure history remain in [registration](../../artifacts/verify-growth/b/registration.md.md) and [admissions](../../artifacts/verify-growth/b/admissions.md).

Next: concurrent admission repair, native identities/action receipts, independent source-improvement checks, reuse exact-currente20 proof for samebinary/hardware/quota ladder, retain failures and next viable routes. Operator owns stopping;40min is checktimeout.

