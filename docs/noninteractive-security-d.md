---
kind: evidence
review_pdf_sources: [{"url":"https://angeris.github.io/papers/ligerito.pdf","page":13,"sha256":"829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257"},{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":7},{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":11}]
---
# Terminal oracle binding and the local PCS extraction obligations

The complete 120-bit knowledge bound remains open. This step repairs a terminal-oracle premise before attempting further security composition. Manifest established bits remain zero and the target remains 120. The exact release profile of the inherited source is diagnostic evidence of that source; it cannot qualify the repaired protocol's performance.

The inherited evaluation verifier checked a supplied scalar against its own final weight and running sum. It did not independently obtain that scalar from a previously fixed oracle. A sum-check terminal requires that independent evaluation. The readable [author version of Ligerito, May 2025, Section 6.2](https://angeris.github.io/papers/ligerito.pdf#page=13) discloses the final folded vector before its final queries and terminal check.

The repair sends the bottom folded vector before the final row-query set, absorbs a version marker and its canonical elements into SHA-256, and evaluates its MLE independently at the remaining sum-check coordinates. The redundant wire scalar must equal that result. Both the scalar equality and the final product identity are checked. Zero-recursion proofs reveal the vector before the top query set. Recursive proofs reveal it after the final partial fold and before that level's queries. All table lengths come from validated geometry, and truncated or extended encodings reject. The C3 transcript domain advances to `magnetar-m3-c3-requested-cycles-tape-f256-terminal-v4`; prior proof bytes are incompatible.

The native terminal controls cover both code bases at zero, one and two recursive levels: six honest arguments accept; thirty changes to the bottom vector, its length, the terminal scalar or the public evaluation claim reject. Serialization and its independent size model agree in those cases. The PCS library suite also exercises byte changes, multiple recursion levels and honest randomized instances. These are supporting implementation controls, not a complete extraction theorem. [Native test](../crates/mpcs/tests/terminal_binding_d.rs.md), [PCS output](../artifacts/root-d/baseline/terminal-pcs-retry.log.md).

## The conditional row-distance lemma

Write K for the native 128-bit binary field and E for its implemented quadratic extension. An RS row oracle has N rows, message dimension k, and distance d=N-k+1. Let t=floor((N-k)/2). Suppose an entire fixed oracle X has joint row distance at most t from the encoding of a recovered matrix T. Suppose also that an incorrect successor y is fixed before the queries, for a fixed column-fold vector r.

Linearity makes the honest folded encoding encode(T*r). Its difference from encode(y) is a nonzero RS codeword and therefore has at least d nonzero rows. Folding X can change at most t of those rows. Thus X*r and encode(y) disagree in at least d-t rows. If S distinct uniform queries are drawn, the probability that all miss these disagreements is

```text
choose(N-(d-t), S) / choose(N, S)
  <= (1-(d-t)/N)^S
  <= ((1+k/N)/2)^S.
```

The first inequality follows by exposing draws without replacement; each successive agreement fraction is no larger than its first. The second follows from t<= (N-k)/2. This proof uses a recovered near oracle and a successor fixed before the query set. It does not prove that an arbitrary committed oracle is near a codeword.

Twenty-four native geometries cover both bases, extension-field folds, unique-radius oracle recovery and exact distinct-query combinatorics. The Lagrange cases construct minimum-distance differences and reach the d-t distance bound. [Native property scenarios](../crates/mpcs/tests/noninteractive_fold_d.rs.md), [receipt](../artifacts/root-d/fold-receipt.json.md).

## The fixed first coordinate is a pair embedding

The ring-switch output point begins with the public coordinate c, followed by fresh sum-check coordinates rho. Let tau be the extension generator and A=tau/MU. The implementation has 1+c=A and c=A*tau. For K elements a,b,

```text
(1+c)*a + c*b = A*(a+tau*b).
```

The map (a,b) -> a+tau*b is a K-linear bijection into E, and A is nonzero. Pairing adjacent columns therefore preserves joint row distance exactly and commutes with the K-linear RS encoder. A claimed random-fold theorem must apply to the remaining fresh coordinates after this deterministic pair map; treating c as a uniform random draw is incorrect. Sixty-four native row controls check this identity and its row-distance preservation on both bases, including modified non-codeword rows. The same source test covers these controls. This maps the fixed coordinate; it does not supply quantum commitment extraction.

## A usable primary theorem for the far-oracle branch

Diamond and Gruen, *Proximity Gaps in Interleaved Codes*, CiC 1(4), January 2025, [Theorems 1–3 and Corollary 1](https://cic.iacr.org/p/1/4/8/pdf#page=11), prove the tensor proximity statement up to the unique-decoding radius. In their notation, a fixed interleaved RS word farther than t from the code has a uniformly random theta-coordinate tensor fold within t of a scalar RS code with probability at most theta*N/|E|. Their theorem applies to a code over E with the native evaluation domain embedded in E. The tensor and Lagrange message bases span the same RS code. The fixed pair map above supplies the necessary first-coordinate treatment; deeper component-split rows also rejoin through the same field isomorphism.

These source facts give a route to the previously missing far-oracle branch for a classical full oracle. The implementation mapping still needs independent review and a prefix predicate for every fold, glue and terminal consumer. Local error terms must use actual supports: production weights are powers of one E challenge, so a nonzero S-entry batching residual has polynomial degree at most S-1, rather than the degree-one bound for independent weights. Merkle extraction, adaptive preprocessing, grouped query draws, the challenge counter/absorption interface and a source-compatible noninteractive compiler remain separate obligations. The prior full-version compiler download still returns HTTP 403; its abstract or slides do not supply missing finite constants.

## Source quality and cost

The inherited Ligerito text has 50,083 NUL bytes and no readable theorem statements. The new readable extraction is separately dated May 2025 and pinned to the author PDF hash above; it is not silently treated as the later ePrint revision. Rendered author pages 5 and 14 print a minus sign in the query base, while page 17 uses (1+rho)/2 for its schedule. That inconsistency is retained; the commission's regime and the independent distance argument above use (1+rho)/2. Native access to the CiC PDF returned 403 while the web tool retrieved its full thirteen-page text; its byte hash is unknown.

The repair adds exactly 32*2^mu_R bytes per PCS opening before schedule changes. The byte model now includes that vector and clamps query counts to the number of rows. The optimizer chooses among the same query/level envelope with that full cost included. [Independent before/after schedule accounting](../artifacts/root-d/terminal-model.json.md). Actual full-proof byte accounting and release gates are required before promotion. Speed and size targets remain unchanged.

## Independent continuation on the isolated joint candidate

The noninteractive worker reviewed terminal-v4 and isolated e928eeb (c040dc1
production code). The [conditional PCS argument](../artifacts/noninteractive-d/pcs-argument.md)
now spells out distance preservation *to the code* under the pair map, the
near/far successor cases, power-weight degrees, glue losses and recovery through
the disclosed bottom vector. The [joint recovery artifact](../artifacts/noninteractive-d/joint-extractor.rs)
checks native roots, recovers whole near oracles and verifies the exact shared
subcube relation. It supplies no Merkle or quantum extraction interface.

The [independent review](../artifacts/noninteractive-d/review.md) retains a narrow
nested-codec hardening proposal and its before/after controls. The complete
noninteractive theorem remains open: the [compiler map](../artifacts/noninteractive-d/fiat-shamir-map.md)
names the actual same-state challenge expansion, unaffiliated path bytes,
preprocessing/adaptive-instance obligations and unavailable full-version
constants. No adversary query cap is assumed and established bits remains zero.
