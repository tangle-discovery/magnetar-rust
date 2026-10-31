---
kind: process
---
# Verified profile; final Knowledge publication unconfirmed

Source:948144a; profile2^20:complete; proof-verification:accepted; final-publication:blocked-by-tool.

Native prover wall1723.6904864795506s, CPU2753.411219s, wait4 peak6846236KiB. Proof914808B; key155B. Native verifier accepted125.239782ms wall/80.990ms CPU. Real trace732652nonhalt rows +315924halted tail rows=T1048576; output7f511615282440b6 agrees with146525-step reference. Offline locked build,14/14selfcheck, current-binding controls,8/8packet canaries, capsule materialization/tamper rejection and recovered-native-proof verification pass. security_bits0; no protocol/tuning changes.

All69raw capsule part pages were successfully knowledge_recorded under pages/magnetar-rust-sandbox/work/prover-rate/profile/artifacts/transport/. Archive SHA256f9b8dbcb499a45c1dd398ccbd7ec5e5f36d61a7c6a863b44dfbef0e93e7aa90c,1650729B. Full current-stage-profile.md, capsule.tar.gz, capsule-manifest.json, all source/measurement identities and delivery checks are committed at a75e32e62ecc9534b4e318c1ebaf2d0a5804fab1, pushed/confirmed on refs/disco/magnetar-rust-sandbox-20261031g/sandbox-1bebbcf33d04. This status adds a later documentation commit.

Final existing-page reads were asynchronous: knowledge_read#12 said running and explicitly said nothing failed; its result was not delivered in this turn. Bulk final publication then returned HTTP502. A smaller capsule-manifest.json.md + verified-stage-profile.md proposal returned HTTP404. report_blocked with the exact failing proposal also returned HTTP404. Therefore the final report/state/manifest Knowledge updates are UNCONFIRMED, and the existing current-stage-profile.md Knowledge page may still show running. Do not interpret that stale page as native proof failure or claim the final pages were published.

Recovery: restore the maintained Knowledge route, read existing page digests, then knowledge_record current-stage-profile.md and the code/artifact files from this worker ref under the owned prefix. Publish artifacts/capsule-manifest.json.md as one fenced block; materialize-capsule.py recovers all69part payloads and checks the complete archive/file hashes. Parent alone integrates canonical stage-profile.md. No release or promotion performed.
