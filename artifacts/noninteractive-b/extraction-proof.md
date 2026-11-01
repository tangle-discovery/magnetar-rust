---
kind: evidence
---
# Conditional straightline oracle recovery

Let K be the native F128, E its implemented quadratic extension F256,
D=(x_0,...,x_{N-1}) the distinct tower domain, k=2^mu, N=k*2^e,
and C the row code of matrices whose columns are evaluations of K-polynomials
of degree below k. A row symbol contains all columns, including both adjacent
components of every E value when `evalarg::split_table` is used. Set
t=floor((N-k)/2).

**Lemma.** Given the entire classical row oracle Y within t bad rows of C,
`extract_table(Y,mu,e,basis,t)` deterministically recovers its unique native
message. Runtime is O(width*N^3) K operations and O(N^2+width*N) elements;
the first-order source implementation uses a dense solver. It uses neither
random challenges nor rewinding. Full-oracle access and proximity are premises.

Proof: two distinct matrix codewords differ in a column. That column is a
nonzero polynomial of degree at most k-1, so it vanishes at at most k-1 points.
The row distance is at least N-k+1. Since 2t <= N-k, at most one codeword lies
within t bad rows of Y.

For one column y, Berlekamp--Welch solves
Q(x_i)=y_i*E(x_i), deg Q<k+t, with monic E of degree t. There is a solution:
multiply the product of the actual bad-point factors by any monic factor of
the remaining degree to make E, and set Q=P*E. For every solution, Q-P*E has
at least N-t roots and degree at most k+t-1. Since N-t>=k+t, it is zero.
Thus division by monic E recovers P uniquely, even if the linear system has
free variables or fewer than t actual errors. The implementation checks exact
division and the resulting distance, and rejects inconsistent systems. The
actual common bad-row set bounds every column's errors, so all columns decode.
The final union-of-bad-rows test is essential: separate column proximity alone
can admit a matrix farther than t in the row metric. The native negative
control constructs exactly this case.

For Lagrange input, evaluate P on the first k domain points to recover the
committed message. For Tensor input, its basis element indexed b is the
product of the native monic linearized g_i for bits i of b. Its degree is b
and leading coefficient is one. The change from tensor coefficients to
monomial coefficients is unit triangular. Evaluation on k distinct points is
invertible. Solving the tensor evaluation matrix therefore recovers the exact
native message. Native controls use `encode_matrix_basis` and check the
recovered table against a separate Lagrange reencoding.

Because D is contained in K, E-polynomials have evaluations P_lo(x)+tau*P_hi(x).
Their adjacent K component columns are exactly the source's pair split. The
same row metric counts a disagreement once if either component differs.
The E code has the same degree/distance bound, and component encoding commutes
with every E-linear combination. There is no extra factor two in the distance
or elementary row-miss probability from component splitting. This fact alone
does not prove Ligerito folding proximity or its power-weight batching bound.

## Local round-by-round sumcheck predicate

Suppose full-oracle recovery has fixed all polynomials in a sumcheck's target
F, and the prefix's claim c differs from the true remaining Boolean-cube sum.
The verifier checks g(0)+g(1)=c for the prover's degree-d round polynomial g.
The true round polynomial h has h(0)+h(1) equal to the true sum; hence g-h is
nonzero of degree at most d. At uniform fresh r in the stated field, at most
d field values make g(r)=h(r). Thus the false-claim predicate changes to true
with probability at most d/|field| in this round. At the final round, the
verifier's genuine oracle evaluation rejects a remaining false claim.

This is a local knowledge-preserving transition conditional on fixed recovered
oracles and the terminal check. The extractor is the earlier deterministic
oracle recovery, not interpolation from accepting challenge transcripts.
The proof applies even with quantum private state before the fresh classical
challenge: condition on the classical round polynomial and fixed oracles.
It does not apply directly to a challenge computed from a queried random
oracle; the noninteractive compiler must supply that reduction.

The composition contract for each reduction is: prefix relation, fixed oracle
handles, sent message and degree bound, challenge distribution, output claims,
terminal consumer, and a witness-reconstruction map. The source map inventory
records code sites without equating site count with rounds or adversary queries.
If any terminal consumer or proximity lemma is missing, whole-system extraction
remains UNKNOWN. A union of local d/|field| terms cannot manufacture the missing
global knowledge predicate or a Fiat--Shamir theorem.

## Native evidence and cost

`cargo test --release --offline --locked -p mpcs --test noninteractive_extractor_b`
passes six tests, including24boundary-recovery geometries, both native bases,
component-pair recovery, E-linear compatibility, a joint-row-distance canary,
outside-radius rejection, duplicate-point and malformed-oracle rejection.
The general argument above establishes the lemma; these finite checks establish
implementation support on the tested geometries. This adds zero proof bytes,
zero verifier/prover work, and no production parameters or protocol changes.

Missing next premise: derive a source-compatible relaxed/strong round-by-round
knowledge predicate for the actual Ligerito fold and compressed row constraints,
with this decoder as its recovery map. After that, the composed IOP and selected
ROM/QROM compiler still require their complete finite constants and regimes.
