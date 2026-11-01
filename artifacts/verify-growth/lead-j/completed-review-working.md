---
kind: evidence
---
# Repaired pair and faithful guest — independent lead review

The completed frozen-source pair meets the fixed eightfold verifier-growth bar. The lead recomputed raw medians, verified native/source digests and replayed both proof artifacts with acceptance and rejection controls. [Pair receipt](../../artifacts/verify-growth/lead-j/repaired-independent-review.json.md), [recheck code](../../artifacts/verify-growth/lead-j/check-completed-pair.py.md).

| Observation | Small | Large | Ratio |
|---|---:|---:|---:|
| Padded rows | 4096 | 1048576 | 256 |
| Retired instructions | 3141 | 732652 | 233.254378 |
| Median process wall ms | 53.236184 | 40.977389 | 0.769728142 |
| Median process CPU ms | 52.508 | 40.307 | 0.767635408 |
| Median warm compute ms | 12.18 | 14.15 | 1.161740558 |
| Median peak RSS bytes | 31981568 | 31981568 | 1.0 |

Measurements ran on worker host 922dc 1b 72d 6d with EPYC-Genoa, eight CPU-equivalents quota,16GiB, six threads and Rust 1.99.1. Independent native controls ran on lead host 978fdd 791b 60. Parent controls are separate from worker performance samples. The two honest proofs are complete, with exact requested-budget headers. Both rungs reject proof changes, wrong output, cross-program keys, changed caller requests and coordinated serialized-request/flag changes. The lead executed 15 paired control commands plus 4 capsule replays. It matched every declared source/vendor/native digest and independently required positive finite timing values. No timing is inferred from the interrupted earlier process.

Frozen native source 464ca 042f 9626e 9634f 90935f 566061d 1c 5c 75d 6. Source/artifact worker refa 859fcc 508d 05d 2bfbcafc 20954c 5dfd 267a 598d; honest-pair evidencea 70f 6bd; portable capsule 332dcc 2. [Worker report and portable archive](routea-repaired-j.md). Program-free working directories are measured; an OS read-denial jail and full-system soundness are not established. Source/parameter changes require remeasurement.

The Keccak candidate independently matches 37 preserved reference inputs and 40 native commands. The lead re-executed the delivered ELF in the separate RV 64I interpreter, compared each output to the source-independent model, re-verified eight honest proofs and confirmed overrun and changed-budget rejection on four seeds. The zero seed retires 4705 instructions versus the independently reproduced 7038 baseline; sampled candidate counts range 4701–4722. Requested 4096 still rejects. No universal lower bound or faithful 4096 fit follows. [Guest receipt](../../artifacts/verify-growth/lead-j/guest-independent-review.json.md), [replay code](../../artifacts/verify-growth/lead-j/check-guest-replay.py.md), [candidate and prior attempts](guest-fit-j.md). Root owns integration and the full theorem/claim ledger.

Recompute the pair from preserved Git artifacts (the source and artifacts must match the named frozen refs):

```sh
python 3 artifacts/verify-growth/lead-j/check-completed-pair.py
python 3 artifacts/verify-growth/lead-j/check-guest-replay.py --out FRESH_OUTPUT
```

Expected decisive lines: INDEPENDENT_REPAIRED_PAIR_PASS and INDEPENDENT_GUEST_PARTIAL_REPLAY_PASS. The second command writes fresh logs and review.json without replacing preserved evidence. Its independent reference modules are [RV 64I VM](../../artifacts/verify-growth/lead-j/guest-ref/rvref.py.md), [ELF/ABI adapter](../../artifacts/verify-growth/lead-j/guest-ref/qemu_abi.py.md), [workload models](../../artifacts/verify-growth/lead-j/guest-ref/models.py.md), [assembler support](../../artifacts/verify-growth/lead-j/guest-ref/rvasm.py.md).
