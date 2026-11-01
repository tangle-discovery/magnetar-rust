---
kind: process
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

I am implementing the terminal-table consumer as isolated artifact code and native
controls. Root and the PCS/proof-size owners must review integration: this changes
the PCS codec/transcript order. For final dimension mu, replacing the final mu
quadratic round messages and scalar by a full F256 vector changes raw PCS payload
by 32*2^mu - 96*mu - 32 bytes, if all other fields are held fixed. This may be large
at current mu=15, so no performance or size acceptance is asserted. Exact native
schedule costs will be supplied. No unsupported parameter inflation is proposed.

The oracle-to-commitment extraction and finite ROM/QROM compiler obligations
remain independent unknowns after this repair. In particular, a full classical
row oracle is not being substituted for quantum commitment extraction. Root owns
integration and independent review; manifest established security stays 0.
