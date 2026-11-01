---
kind: process
---
# Three verifier-growth lane registrations

Current f1b9fcf 2^20 verify growth = UNKNOWN; Keccak 5135 > 4096 remains open.

All three serialized Runtime spawn calls returned worker identities. This does not yet establish three running native sandboxes.

| Lane | Runtime identity | Returned status | Native sandbox/action receipt |
|---|---|---|---|
| true-trace ladder | magnetar-rust-sandbox-20261101b:s3:s0 | acquiring | pending |
| Keccak budget | magnetar-rust-sandbox-20261101b:s3:s1 | queued | pending |
| Merkle budget | magnetar-rust-sandbox-20261101b:s3:s2 | queued | pending |

Each authored and admitted profile uses codex/openai/gpt-6.1-sol, reasoningEffort xhigh, credentialSource subscription, failOnError true. Canonical be-ambitious, research-director and profile-authoring hashes and commission/previous/claims/reviewplan bytes are in returned resourcesFromPath receipts. No box has been counted from desired topology and no native action has been invented. Root alone monitors; this lead consumes settlement/journal events and ends its turn for re-entry. Runtime provisioning/seat queue is unresolved; no seats are changed and no foreign sandbox execution is attempted.

Profile digests in lane order: ba3806a8a90395a6d5b9427b3e148ee817cbd7116b0829d6d309c0e30a604ee7; b12fccf0afbf060cc35fccf63d91a7fce9326553db5173db983f401b6a325e65; 993e0e514065ce7a3e8fe6fbba21556dc13da4b89c27d1866cb0180ac5eee20f.

Working checkpoints pushed through configured disco ref sandbox-7f32f2389808:5289e04 staffing,597e5a9 Merkle contract diagnostic. Code remains f1b9fcf plus inherited registration/docs; no protocol or guest source changed here.

The local diagnostic [script](hash-contract.py.md) and [output](hash-contract.json.md) reproduce that the fixed two-level mounted contract has five SHA256 calls and seven standard padded compression blocks in the direct algorithm. Depth1..4 direct-algorithm counts are4,7,10,13 blocks. These are message/padding counts, not a universal instruction lower bound. Preserve standard padding and disclose the distinction from the shorthand five-compression budget. Rerun: python3 artifacts/verify-growth/b/hash-contract.py. It computes expected outputs with hashlib, but has not measured a delivered ELF.

Full selfcheck.sh includes a fresh e20 prove, so it must be coordinated with the single frozen-profile producer to avoid duplicate expensive work; a static check or partial check is not reported as a completed full selfcheck.

Pending Knowledge publications: b.md #5 and initial full staffing artifacts #7. Mutation lock failures and exact error are retained in the initial journal. Publish success remains pending.

