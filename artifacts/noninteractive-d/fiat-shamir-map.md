---
kind: evidence
review_pdf_sources: [{"url":"https://arxiv.org/pdf/2003.05207","page":12,"sha256":"73c54083050c9170769ca3cfbe38f05395e4a6db39e4fffa1b8992b59ef824aa"},{"url":"https://eprint.iacr.org/2019/834.pdf","page":47},{"url":"https://zihanhu.cn/assets/pdf/pq-bcs.pdf","page":88,"sha256":"1be128e0e36877a25bab90093b73b5c72b6ca14d1c10d748f1e97cf354aca120"}]
---
# Fiat--Shamir applicability: what can currently be instantiated

There is no complete instantiated noninteractive knowledge theorem for c040dc1
or terminal-v4 in the inherited evidence or this review. The public-coin
full-oracle argument in [pcs-argument.md](pcs-argument.md) closes a narrower PCS
oracle step. It must not be presented as Merkle extraction or a QROM theorem.
No numeric adversary-query cap is supplied by the commission or assumed here.

The source claim is per-round statistical error at most 2^-120. Magnetar's
Theorem 1 separately composes reductions of knowledge and invokes FS in the ROM.
A concrete noninteractive advantage is a function of adversarial resources.
These are separate quantities. A theorem displaying Q dependence can state a
resource-parametric result without choosing Q; it cannot give an unconditional
numeric 120-bit advantage for unbounded Q. No regime or required claim is lowered
by keeping this distinction explicit.

## Active oracle interface

All uses share standard SHA-256. Its ideal-RO restrictions are disjoint by
prefix: raw Merkle leaves begin 0x00, nodes 0x01, and transcript calls begin
MAGNETAR-TS, MAGNETAR-ABS, MAGNETAR-CHAL, MAGNETAR-U32 or MAGNETAR-U64.
Transcript absorption includes a domain u32, data length u32, the data, and the
old 32-byte state. Thus the domain-separated inputs parse without ambiguity.
Distinct input framing allows ideal independent restrictions; it is not a
standard-model proof that actual SHA-256 is an ideal oracle.

`Transcript::challenge_hash` hashes tag || domain || state || counter_u32,
increments that counter with wrapping arithmetic, and leaves state unchanged.
`challenge_field256` interprets all 256 output bits bijectively as E; the older
F128 view interprets only the low half. The active reduction audit must identify
every API caller before giving a complete field-support bound.

For N rows, the sampler uses a uniform accepted u32/u64 residue, retries rejected
words and duplicates, then sorts the resulting set. Its *ideal interactive*
distribution is uniform without replacement. That fact does not map a variable
sequence of same-state oracle squeezes to one compiler random message. The
mapping must include failed draws, duplicate draws, adversarial queries to
different counters and the possibility of exhausting a same-state counter
period. Crossing a counter wrap between different absorption states does not
itself repeat an input; only the complete framed input matters. The source does
not explicitly fail closed on exhaustion. An expected retry count is neither
a worst-case verifier bound nor a limit on adversarial oracle queries.

The joint top openings absorb both rows and paths before their mixing draws.
Canonical Ligerito absorbs rows, roots, round triples and the disclosed terminal
vector; its Merkle paths are checked but not absorbed. Its final scalar is
redundant and checked against the vector's MLE. Mosaic's echoed point is checked
against redrawn challenges; its endpoint value is constrained downstream by ring
switching. A compiler mapping must explain these authenticated/derived auxiliary
messages, rather than assert that every serialized byte enters the hash chain.
With fixed tree geometry, two different valid paths for the same root/index
yield a framed hash collision at their first differing edge; this supplies a
route to treating paths as unique auxiliary responses, subject to a full oracle
and extraction reduction. It does not remove that reduction's loss.

## Primary compiler routes and exact limits

Don--Fehr--Majenz, arXiv:2003.05207v3, Definition 11 and Corollary 13, use a
challenge chain containing the previous challenge. Their displayed inversion
has factor (2Q+n+1)^(2n)/n! for n rounds, with an additional challenge-space
term. See [PDF page 12](https://arxiv.org/pdf/2003.05207#page=12).
That transform is not literally the native absorption chain: previous challenge
outputs are not absorbed, and row-query randomness is expanded by retries.
An interactive quantum extractor and an oracle simulation matching those
interfaces are still needed. Substituting honest challenge counts for Q, or
applying the theorem to an unproved interactive knowledge error, is invalid.

Chiesa--Manohar--Spooner, January 2020 full version, Theorem 8.6, is the
inherited route through round-by-round knowledge soundness. The evidence records
an intermediate database-game bound 6(t^2*epsilon+4*t^3/2^lambda), with game
conversion costs still to add. This is not the final knowledge bound. The full
PDF remains inaccessible here, so its exact strong round-by-round and chain
hypotheses are not independently reverified in this worker. The current PCS
block predicates cannot be silently substituted for a predicate per raw sampler
query. The [official full-version link](https://eprint.iacr.org/2019/834.pdf#page=47)
and the inherited retrieval limitations are retained.

Chiesa--Di--Hu--Zheng, ePrint 2025/2166, latest metadata revision 2026-03-02,
offers the adaptive straightline/state-restoration route. Author slides at
[PDF page 88](https://zihanhu.cn/assets/pdf/pq-bcs.pdf#page=88) give
O((Q+k)^2*kappa_relaxed_RBR + Q^3*2^-lambda). Slides do not expose finite
constants or all hypotheses. A native retry of the public full-PDF URLs gives
403; the publisher PDF URL returns an HTML subscription page, not a PDF. The
author pages point back to the same ePrint. No exact final theorem is imported
from the abstract or slides. The retrieval receipt is [retrieval-d.json](retrieval-d.json).

The currently available exact theorem is therefore a *conditional route*, not
an application certificate. Treat the unspecified simulator/extractor premises
and constants as unknown. Do not replace the quantum theorem by a classical
one or claim a parameter change settles its hypotheses.

## Merkle extraction contract

For each source or recursive root, the reduction needs an immutable row-oracle
handle, with canonical row width, N leaves, index binding and known tree depth,
created before its dependent low-fold challenges. The full-oracle decoder
operates on this handle, not on the few opened rows in a proof. Native leaf
framing is SHA256(0x00 || index_be64 || row_bytes); node framing is
SHA256(0x01 || left || right). C3's key and original roots are bound before
the initial reduction challenges. Internal folded roots are bound before their
row queries. Static roots originate in input-free preprocessing; any adaptive
instance theorem must specify whether and how preprocessing hash access is
counted or simulated.

A classical random-oracle database can provide partial committed vectors by
traversing known preimages. To turn them into the complete oracle used above,
one must justify completion of missing leaves and bound successful later opening
of an unextracted leaf. A collision/guessed-preimage event depends on *all*
relevant oracle queries, not just the honest verifier's opened-path equations.
One cannot read a quantum adversary's oracle-query transcript as a classical
database. The selected quantum vector-commitment extractor must supply that
bridge, including its disturbance, adaptive-instance and resource bounds.

## Outstanding certificate fields

1. Complete prefix relations and witness-reconstruction maps for the active C3
   reductions, including virtual consumers and static-table dependencies.
2. A compatible strong/relaxed round-by-round property for the concrete IOP and
   the actual challenge expansion; source-compatible Merkle extraction.
3. A complete primary theorem, exact oracle simulation and every finite loss,
   with Q and other adversarial resource variables kept explicit.
4. Full interactive composition and the applicable noninteractive conclusion
   under the commission's unchanged regime.

Until those fields are established, manifest established bits remains zero.
This is missing assurance, not a measured attack strength.
