---
kind: evidence
---
# Independent virtual-row budget review

The lead reran the worker's exact committed driver and all twelve native commands passed their expected outcomes. No protocol source changed. Evidence: [native receipt](../../artifacts/verify-growth/lead-j/expansion-review.json.md).

| Requested N | Retired RV64I needed | Active virtual rows | First halted row | Padded proof rows | Prove | Native verification |
|---:|---:|---:|---:|---:|---|---|
| 8 | 9 | Execution stops before halt | Absent | No proof | Reject | Unavailable |
| 9 | 9 | 15 | One | 16 | Accept | Only N=9 accepts; 8/10 reject |
| 10 | 9 | 15 | One | 16 | Accept | Only N=10 accepts; 8/9 reject |

The register-shift instruction expands into seven virtual rows and retires once. At N=8 the guest has already produced its output, yet has not halted; the prover rejects and emits no proof. The honest N=9 and N=10 proofs have different digests despite equal execution and geometry. This tests an exact upper bound rather than silently rounding N to sixteen.

Original extension commits: d2de1d82a24aa7096f7123773e235f242e7cf9e4 and b05f89bf85d707c7c586578e290f05b88f409b3e. They contain evidence tooling and receipts, with no c3.rs change. Root's fetched main3beff8e has no native crate difference from assessed464ca04. Lead replay source, binaries, zero32 input, ELF, argv and host are recorded in the linked receipt and Git artifacts. This replay adds independent development evidence; root owns integration and full scientific acceptance.

Reproduce from the repository root with a fresh output path:

```sh
PATH=/nix/profile/bin:$PATH MAGNETAR_THREADS=6 RUSTC_WRAPPER= python3 artifacts/verify-growth/lead-j/expansion/check-expansion.py --out FRESH_OUTPUT
```

Expected last line: NATIVE_MULTIROW_REQUESTED_BOUNDARY_PASS. [Python driver](../../artifacts/verify-growth/lead-j/expansion/check-expansion.py.md), [independent RV64I/micro row instrument](../../artifacts/verify-growth/lead-j/expansion/check-expansion.rs.md).
