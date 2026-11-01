---
kind: process
---
# Noninteractive B checkpoint

Complete bound=UNKNOWN; manifest established security stays0. Source/evidence
continuation from f1b9fcf, native-session continuity UNKNOWN. No gap-team files
or production parameters changed.

Constructive progress: implemented polynomial-time straightline recovery of a
nearby full committed row oracle, using genuine F128, both native RS bases,
and the F256 component-split layout. Six native release tests pass, including
24geometry/basis boundary cases and a separate per-column-versus-row-distance
negative control. The proof and code are in
[extraction-proof.md](../../artifacts/noninteractive-b/extraction-proof.md) and
[extractor.rs](../../artifacts/noninteractive-b/extractor.rs). This discharges
the conditional codeword-to-message recovery sublemma; it leaves the Ligerito
folding/proximity and global knowledge premises open.

Best whole-system route: CDHZ ePrint2025/2166, modular extractable vector
commitments plus quantum state-restoration knowledge, using a source-compatible
classical round-by-round recovery map. Exact missing premise: the composed IOP's
round-by-round knowledge predicate, including Ligerito proximity/folding and
terminal discharge. The new oracle recovery map is one necessary component.

Latest official metadata reports2026-03-02. Full latest PDF retrieval fails403
at the official ePrint endpoints; publisher PDF redirects to subscription
chapter; institutional EPFL record has metadata and a license but no original
PDF. Exact attempts retained in retrieval JSON. Author's raw Eurocrypt2026
slides retrieved at https://zihanhu.cn/assets/pdf/pq-bcs.pdf, SHA256
1be128e0e36877a25bab90093b73b5c72b6ca14d1c10d748f1e97cf354aca120.
PDF page95states the modular bound only in O-notation, including the quadratic
query loss and cubic Merkle term. This corroborates the viable route; it supplies
no finite constants. No finite theorem imported from these slides.

Native locked offline release build succeeds after provisioning user-local
Rust1.99.1 and removing inherited missing sccache wrapper. Prior native receipts
remain inherited; the new build and extractor logs are current.

Root integration notice: new code lives only in an artifact and a new integration
test. No transcript/hash/codec changes. Proposed next finite-interface repair is
a checked transcript counter cap to prevent challenge-query reuse after u32
wrap; framing and outputs below exhaustion would remain byte-identical. Exact
patch and differential controls will be supplied before root integrates it.

Next work: live interface map, exact rational compositional ledger with explicit
UNKNOWN leaves, bounded counter patch proposal, and genuine transcript/PCS
verification controls. S149/rho1/8 and all inherited unknowns remain.
