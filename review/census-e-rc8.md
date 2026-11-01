# Runtime census beside the checked memory milestone

Observed 2026-11-01T19:00:37.861248+00:00. Root remains in sandbox-75873d473fb4. Runtime's latest team counts are **3 / 0 / 4 working descendants** for prover-rate / proof-size / verify-growth. An earlier observation in this turn was 3 / 3 / 4; the proof-size executor subsequently lost its inbox and reports four descendants down. Root's original and coordinator-repeated steers both returned `delivered:false, runtime-has-no-inbox`. The source and completed outputs remain retained. No replacement was spawned, following the user's explicit instruction.

| Actor | Materialized identity retained in Runtime | Current evidence |
|---|---|---|
| Root | sandbox-75873d473fb4 | Native integration/profile complete; own Tangle CLI confirms running |
| Prover lead s0 | sandbox-fc1576f16fbe | Runtime running; three working descendants, zero down |
| Proof-size lead s2 | sandbox-4969dfdae430 | Runtime running label but stalled, no inbox; zero working/four down descendants |
| Verify lead s3 | sandbox-0713940aa739 | Runtime running; four working descendants, zero down |
| RAM successor s0:s3 | sandbox-cf7370d1f3aa, relayed receipt | Runtime Tangle node; current liveness not independently cross-queried |
| RouteA successor s3:s4 | sandbox-7944969c2f01, relayed receipt | Runtime Tangle node; current liveness not independently cross-queried |
| NI s4; communicator s5 | No new physical receipt | Queued at last observation; excluded from live counts |

Only the root box was freshly confirmed running through the current CLI credential. Reads of the five known child identities returned unavailable (exit1); this is not evidence those boxes stopped. Materialization receipts establish identity, while Runtime graph status establishes the reported actor activity. The exact number of live physical boxes is therefore **UNKNOWN**, rather than the requested 12–16. Completed original workers and cold readers are excluded from current activity. No shared-container substitute was created. The existing canonical gpt-6.1-sol/xhigh profiles and skills remain the requested configuration; queued or down actors do not count as admitted healthy boxes.

This topology is an open release blocker. Root preserves the checked whole deliverable and continues source integration; the idle proof-size work has not been silently converted into a serial queue. Recovery requires a functioning inbox on the existing executor or an external state change; the user has expressly disallowed replacement of existing nodes.
