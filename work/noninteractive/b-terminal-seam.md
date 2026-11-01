---
kind: evidence
review_pdf_sources: [{"url":"https://angeris.github.io/papers/ligerito.pdf","page":13,"sha256":"829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257"}]
---
# Terminal knowledge seam: required source interface

The candidate PCS budget in the previous B handoff requires an authenticated,
fixed terminal table. That premise is not supplied by the current scalar-only
terminal interface. Treat its 120.374153999172-bit number as hypothetical geometry
arithmetic, not an applicable PCS knowledge bound. Complete bound remains UNKNOWN.
The separately proved conditional row-oracle decoder and local DG folding lemma
remain valid; neither supplies the missing terminal authentication.

Root independently replayed the initial six decoder tests at 3e4a71c under
Rust 1.90.0 and integrated that sublemma as 73679cb/d56d45a. This continuation
preserves root's frozen production files and binary. No claim that those tests
certify folding, terminal knowledge or noninteractive extraction is made.

Passive source evidence at evalarg.rs SHA256
208a72c6537f80c38d2a3978f0314a9d1ed61409f8e6a60a84472af2af31362d:
LigeritoProof contains roots, rows, paths, round messages and one scalar w.
The verifier uses proof.w only in its final scalar product equality. A complete
sumcheck knowledge predicate needs the terminal witness evaluation to be supplied
by a fixed oracle/table consumer. Calling the final scalar equality that consumer
was insufficient in the previous candidate argument. I withdraw that applicability
step; the earlier arithmetic remains conditional only.

The [author's Ligerito protocol, PDF page 13](https://angeris.github.io/papers/ligerito.pdf#page=13)
receives the final vector before the final row query set, checks each queried
matrix-vector equality, and checks the remaining inner product against that same
vector. This supplies a concrete constructive next route: a typed terminal-table
consumer that fixes and absorbs the complete last vector before drawing queries,
verifies genuine committed rows against it, and checks its remaining inner product
directly. A further independently sound terminal evaluation argument could be an
alternative; a claimed scalar value alone does not discharge the premise.

The isolated [terminal consumer](../../artifacts/noninteractive-b/terminal-consumer.rs)
and exact codec are implemented. Six native release tests pass using genuine
Merkle openings, both bases and both field representations, with tamper, phase
and strict-length refusal controls. The [prefix-predicate argument](../../artifacts/noninteractive-b/terminal-predicate.md)
explains the local base-case closure and its classical row-oracle scope.
The constructor also freezes prior fold weights and row representation before
query selection; upstream verifier-state provenance remains an explicit premise.

Root and the PCS/proof-size owners must review integration: this changes the PCS
codec and transcript schedule. The exact raw PCS payload change is
32*2^mu - 96*mu - 32 bytes when other root/row/path fields stay fixed.

| Native table log length | Final mu | Added raw PCS bytes | Proposed raw PCS bytes |
|---:|---:|---:|---:|
| 12 | 6 | 1,440 | 197,536 |
| 18 | 12 | 129,888 | 355,168 |
| 19 | 10 | 31,776 | 362,080 |
| 27 | 15 | 1,047,104 | 1,578,464 |
| 36 | 15 | 1,047,104 | 2,146,752 |

All 31 source-selected schedules are in [terminal-receipt.json](../../artifacts/noninteractive-b/terminal-receipt.json).
These are exact payload calculations, not proof-wide benchmark acceptance.
The reference consumer needs O(S*2^mu) field work and O(2^mu) memory; wall-time
change is unmeasured. No parameter inflation or production integration is applied.
The codec and transcript require a new version even when mu=0 gives zero byte
change. Root's frozen source/binary and existing preprocessing roots are preserved.

Integration hooks are evalarg's proof struct, prover terminal phase, verifier
terminal phase and strict serializer/parser; the PCS size model and outer wire
length accounting must follow. The current implicit g evaluation needs a faithful
remaining-target evaluator for the direct final dot product. This implementation
and design contract are supplied for those owners, not merged into their source.

Rerun `python3 artifacts/noninteractive-b/check-terminal-b.py --native`.
`--require-source-premise` exits 1 for the unchanged source. The checker also
refuses three degraded native receipts (missing bindings, bad log hash and
failed process), and the main B ledger explicitly withdraws candidate PCS budget
applicability until this missing terminal premise is discharged.

The oracle-to-commitment extraction and finite ROM/QROM compiler obligations
remain independent unknowns after this repair. In particular, a full classical
row oracle is not being substituted for quantum commitment extraction. Root owns
integration and independent review; manifest established security stays 0.

Root's canonical tape integration 52c1519 was read directly from committed git
objects. Its mpcs/mhash/mfield files match the frozen source, so this isolated
terminal proposal needs no alternate primitive. The separate
[shared-source receipt](../../artifacts/noninteractive-b/shared-source-delta.json)
records the tape/C3/compact-factor changes and conditional 309/2^256 tape budget.
The terminal premise remains MISSING at that canonical source as well.
