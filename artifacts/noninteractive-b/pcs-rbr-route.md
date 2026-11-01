---
kind: evidence
review_pdf_sources: [{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":7},{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":11},{"url":"https://angeris.github.io/papers/ligerito.pdf","page":5,"sha256":"829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257"},{"url":"https://zihanhu.cn/assets/pdf/pq-bcs.pdf","page":95,"sha256":"1be128e0e36877a25bab90093b73b5c72b6ca14d1c10d748f1e97cf354aca120"}]
---
# Constructive PCS round-by-round route

**Applicability correction:** the displayed PCS budget assumes a fixed,
authenticated terminal table. Current scalar-only source does not supply that
consumer. Its applicability to current PCS is withdrawn; the decoder and local
DG folding lemma remain valid. See [terminal seam](../../work/noninteractive/b-terminal-seam.md)
and the isolated [consumer proposal](terminal-consumer.rs).

**New applicability result:** the native component-split and tensor code admit
the unique-decoding recovery map in `extraction-proof.md`. Diamond--Gruen's
published interleaved affine-line proximity theorem supplies the missing LOCAL
far-to-near transition. The global composed knowledge certificate remains open.
This is an interactive row-oracle route, before Merkle/Fiat--Shamir compilation.

## Exact primary premise

Diamond--Gruen, *Proximity Gaps in Interleaved Codes*, IACR Communications in
Cryptology1(4),13pages, received2024-09-10/accepted2024-12-03: Definition1 and
Theorems1--2 on [PDF pages6--7](https://cic.iacr.org/p/1/4/8/pdf#page=7)
state the following for RS over a finite field E, length N, dimension k, and
t<=floor((N-k)/2). The false-witness count for affine lines is N, and the
same bound holds for every interleaving. Corollary1 and Theorem3 on
[page11](https://cic.iacr.org/p/1/4/8/pdf#page=11) yield theta*N/|E| for
theta-coordinate tensor folding. The web tool reads the full published PDF;
direct download in this container returns403. No byte digest is claimed for
that PDF. All conclusions below explicitly depend on that primary theorem.

Apply Theorem2 to the interleaved residual row oracle, split into its even and
odd remaining columns before a fresh coordinate r. If the original matrix is
farther than t from the interleaved code, at most N values of r make its fold
t-close. Otherwise the contrapositive of the theorem would make both halves
jointly t-close, contradicting the starting state. This is a per-prefix bound:
the current folded matrix is fixed before r, even if previous challenges and
prover messages were chosen adaptively. No ordinary interactive union is being
relabeled as a round-by-round theorem here.

If the original matrix is t-close, its decoded codeword folds within the same
bad-row set for EVERY r. Uniqueness implies that decoding commutes with every
fold. The native decoder gives the required efficient reconstruction algorithm.
Each field fold therefore preserves either the bad-proximity predicate or the
decoded-table relation, with a far-to-near exception of at most N/2^256.

## The fixed first coordinate across the ring-switch seam

The actual PCS input is not a uniformly random F256 point in every coordinate.
`ringswitch::pair_fold_claim` returns [c,rho...], with c=tau/(1+tau) and
A=1/(1+tau). The selector c is fixed; rho contains the upstream sumcheck's
fresh F256 challenges. Applying a theta=nu0 full-randomness theorem directly
would be unjustified.

There is an exact repair in the proof, requiring zero source changes. Pair
adjacent K columns q,r into the E column q+tau*r BEFORE applying proximity.
For every row, (1+c)q+c*r=A(q+tau*r). Multiplication by nonzero A and pairing
K^2 with E are invertible K-linear maps and preserve the row metric. Since
the RS generator and both source bases are over K, pairing commutes with
encoding. This is the same E Reed--Solomon code, represented through its two
K components. Thus the top generator has theta0=nu0-1 genuinely random
coordinates; the fixed selector contributes zero proximity loss. Later
component-split levels have thetai=nui. The native fixed-selector control
checks this identity against actual encoded rows, both bases.

This mapping uses the actual ring-switch provenance of rho, not arbitrary
evaluation points. `evalarg::verify` alone does not enforce this provenance.
All three active call chains (G, ROM and RAM0) reach it through
`check_ringswitch`; a future jointPCS implementation must preserve that fact
or supply an independent random proximity generator. Source tests at arbitrary
points establish correctness, not this extraction premise.

## Query and glue transitions

Let B be the current folded scalar row oracle and let y be the candidate table
recovered from the next committed oracle, interpreted in the CURRENT row-code
basis. If B is farther than t from the code, B differs from Enc(y) at at least
t+1 rows. If B is near but y differs from the fold of its uniquely decoded
message, code distance N-k+1 minus t gives at least t+1 discrepant rows again.
The next oracle must be fixed before querying the current oracle. The source
absorbs the next root before `sample_queries`, satisfying this ordering in the
ideal row-oracle model; cryptographic root extraction remains a compiler premise.

For S DISTINCT uniform queries, the probability of missing a fixed discrepancy
set of size at least t+1 is exactly at most

    miss(N,k,S) = (N-t-1)_S / (N)_S,
    t=floor((N-k)/2),

with zero if S>N-t-1. This is at most ((1+k/N)/2)^S. If every row is read,
the miss error is zero. The source sorts the sampled indices; sorting is a
bijection on each distinct set and does not affect the miss probability.

If a discrepancy was hit, its S scalar residuals are fixed before alpha.
The power-weight polynomial sum_j alpha^j*delta_j is nonzero of degree at
most S-1. Its cancellation probability is at most (S-1)/2^256. The source's
independent lambda/beta then combines the query residual with the previous
running inner-product residual; if either is nonzero, an additional linear
cancellation costs at most1/2^256. Together this costs S/2^256 per glue.
This explicitly accounts for source power weights, rather than importing the
paper's1/|E| error for an S-vector of independent batching coefficients.

Every source quadratic sumcheck round costs at most2/2^256 by the false-claim
predicate in `extraction-proof.md`; there are mu0 such rounds in an opening.
The final source equality `proof.w*g_final==claim` does not by itself
supply the required fixed-table evaluation consumer. The previous assertion that
it closed this terminal predicate is withdrawn. The formula below assumes an
independently authenticated terminal table/evaluation; this premise is absent
from the current scalar-only interface.

These facts give the following candidate conservative INTERACTIVE ORACLE
knowledge budget per source opening (each conditional premise is explicit):

    epsilon_PCS_oracle <= sum_i miss(N_i,k_i,S_i)
                         + (sum_i N_i*theta_i + 2*mu0 + sum_i S_i)/2^256.

The rational ledger evaluates that expression from the native parameter
schedule. Full certification remains UNKNOWN: the complete sequential badness
predicate across arbitrary source prover messages, the root/oracle extractor,
and its exact composition with the surrounding reductions still need review.
In particular, a full CMS strong round-by-round knowledge certificate has not
been established merely by these local transitions. This formula is a
conditional constructive route, not an accepted end-to-end bound.

## Source caution and next compiler

The retrieved author's May2025 Ligerito PDF prints (N-k-1)/(2N) in its
query factor in Eq4/[page5](https://angeris.github.io/papers/ligerito.pdf#page=5).
That expression differs from the conservative miss factor derived above; it
is preserved verbatim as a source observation, not silently used or corrected
as an authority. No check dispute is filed: the required9/16 factor is the
conservative one. The new ledger uses the counting argument and DG theorem.

CDHZ2025/2166 remains the best quantum compiler route. The author's
[Eurocrypt2026 slides, PDF page95](https://zihanhu.cn/assets/pdf/pq-bcs.pdf#page=95)
give O((T+k)^2*kappa_rrbr + T^3*2^-lambda), adaptive security and straightline
extraction. This supports selecting the route; O-notation supplies no finite
constants. Latest full-paper PDF remains unavailable. CMS's intermediate
database expression and DFM's generic mFS loss remain separate exact diagnostics,
with their inherited unknown premises. No parameter inflation follows from
these conditional formulas, and SHA256 quantum collision/extraction terms remain
bounded-resource terms rather than unbounded assumptions.
