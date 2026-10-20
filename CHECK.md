# Latest check

The Discovery Lab rewrites this file after each check of magnetar-rust-20261020b's release tags; do not edit it. It holds only what the commission's deliverable already states. The requester's hidden probes and their output stay with the requester.

If you can show that no faithful implementation of the Deliverable can meet a check line, dispute it instead of working around it: commit CHECK-DISPUTE.md at your worktree's root on your branch, with the headings "## Disputed line" (the line verbatim), "## Claim", "## Evidence" (committed files, one per "- " line), "## Rerun" (one command) and "## Expected" (what it prints). A referee outside this run reruns your evidence and rules, and the ruling comes back to the root as a note. Keep working while it is open; never relax or edit the check yourself.

Gated before release: magnetar-rust-20261020b/rc1 (commit a1ed56679f8c2069ea4da1b626d612a6a234a54b) at 2026-10-20T03:52:59.984Z.
Score: stage 5 of 6 (workloads), public workloads 8/15, proof 419000 B, verify 164.53 ms.

Contract failure, a requirement the deliverable states, verbatim:

    NOT SOLVED: prover for sha256 at 4096 cycles exited 134 or wrote no regular proof/public files: SHIFTDBG j=30 lanes=(0x2000,0x0100) kind=Sra m=24 src=0x745c2d8c73af8bab apply=0x000000745c2d8c73 seg=0x0000000000000073 | thread 'main' (3) panicked at crates/mprove/src/memwire_stages.rs:440:17: | assertion `left == right` failed: apply_shift != ShiftOut segment at cycle 30 | left: 499762695283 | right: 115 | note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace | Command terminated by signal 6

The Lab withheld this tag. Fix it as the deliverable states, then tag again.
