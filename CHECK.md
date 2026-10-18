# Latest check

The Discovery Lab rewrites this file after each check of magnetar-rust-20261018b's release tags; do not edit it. It holds only what the commission's deliverable already states. The requester's hidden probes and their output stay with the requester.

If you can show that no faithful implementation of the Deliverable can meet a check line, dispute it instead of working around it: commit CHECK-DISPUTE.md at your worktree's root on your branch, with the headings "## Disputed line" (the line verbatim), "## Claim", "## Evidence" (committed files, one per "- " line), "## Rerun" (one command) and "## Expected" (what it prints). A referee outside this run reruns your evidence and rules, and the ruling comes back to the root as a note. Keep working while it is open; never relax or edit the check yourself.

Checked: magnetar-rust-20261018b/rc14 (commit 48a3930a69b90b314c9b2ac0b42ba6fe18633dee) at 2026-10-18T23:19:07.484Z.
Score: stage 1 of 6 (manifest), public workloads 0/15.
Verdict: NOT SOLVED, at the contract failure below.

Contract failure, a requirement the deliverable states, verbatim:

    NOT SOLVED: magnetar.json must declare security_bits as an integer of at least 120 (the Deliverable's 120-bit provable security)

Fix it as the deliverable states, then tag a release again.
