---
kind: evidence
review_pdf_sources: [{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":11},{"url":"https://angeris.github.io/papers/ligerito.pdf","page":13,"sha256":"829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257"}]
---
# Conditional oracle knowledge argument for the repaired PCS

Scope: c040dc1 production files as included in e928eeb, plus the worker's
serialization-only shape check. This is an argument in a public-coin IOP with
complete immutable classical oracles. It does not extract those oracles from
Merkle roots or a quantum random oracle. It does not certify the complete C3
reduction. The source conditions below are essential, including the distribution
of the evaluation point; the generic `evalarg` API does not enforce them.

## Fields, code and coordinate order

K is GF(2)[x]/(x^128+x^7+x^2+x+1). E is K[tau]/(tau^2+tau+MU),
MU=x^121 in that packing basis. Native irreducibility controls check Tr(MU)=1.
E has 2^256 elements; a canonical 32-byte string is a bijective E encoding.
All degrees and mixing probabilities here use E, not an F128 challenge embedded
in E. The RS evaluation points are the distinct K tower points, embedded in E.
For a level with k=2^mu and N=k*2^e, the scalar E code has distance
d=N-k+1 and unique radius t=floor((N-k)/2). Distance between interleaved
words counts a row once when any column differs.

The source's variables are LSB first: a table entry is T[b*2^nu+c], so its low
nu coordinates fold columns, and its high mu coordinates index the message.
The tensor basis polynomial indexed b is monic of degree b, with lower degree
terms; its change of basis from monomials is triangular and invertible. The
Lagrange basis on k distinct points is also invertible. Both therefore encode
the same RS code. A change of message basis changes the recovered message, not
the code space, degree bound or distance.

## Deterministic pair coordinate

`ringswitch::pair_fold_claim` prepends c=1+tau/MU and scales the value by
A=tau/MU. Since A*tau=1+A=c, for a,b in K,

    (1+c)*a+c*b = A*(a+tau*b).

Pairing adjacent K columns is a K-linear bijection from two K columns to one
E column. Because the encoder matrix is over K, it maps the entire interleaved
K code onto the corresponding interleaved E code. It preserves distance *to
the code*, as well as pairwise row distance. Multiplication by A is an E-linear
code automorphism. Thus the fixed first coordinate costs zero error and removes
one random tensor coordinate; it cannot be counted as a uniform challenge.
The same argument applies to every later component-split oracle, without the A
factor: adjoining consecutive lo/hi columns exactly recovers its E row symbols.

## Far and near cases

The primary input is Diamond--Gruen Corollary 1 and Definition 2: for RS codes
in the unique radius, a far interleaved word has a near random theta-coordinate
tensor combination with probability at most theta*N/|E|. The row/column
orientation in that paper is transposed relative to this implementation.
See [the printed corollary](https://cic.iacr.org/p/1/4/8/pdf#page=11).
This uses a proved RS theorem, not the paper's conjecture about general codes.

Apply it after the exact pair map. A far top oracle remains far after its low
fold except with error (nu_0-1)*N_0/|E|. For deeper E oracles the corresponding
term is nu_i*N_i/|E|. This application requires those low coordinates to be fresh
independent uniform E values after the source oracle was fixed. In active C3,
the original roots precede the ring-switch sumcheck challenges, and the shared
H root precedes the joint sumcheck challenges. Arbitrary caller-selected low
points do not satisfy this premise.

If a source word is far and its fold remains far, it disagrees with the encoding
of *any* proposed successor in at least t+1 rows. If it is near the unique
encoding of a native message T, and the proposed successor differs from T folded
at the low point, the two codewords differ in at least d rows. Source errors
can remove at most t disagreements, leaving at least d-t >= t+1 rows.
The successor is fixed before queries, so these are fixed disagreement sets.

For q distinct uniform queried rows, their miss probability is at most

    M(N,k,q) = choose(N-t-1,q)/choose(N,q)
              <= ((1+k/N)/2)^q.

The numerator is zero if q>N-t-1, including a fully opened oracle. This handles
odd N-k without rounding in the wrong direction. Sorted deduplication after
uniform draws samples a uniform subset in the ideal interactive model.

## Canonical Ligerito continuation

Assume the complete row oracles are immutable when sent. For a near oracle,
the inherited Berlekamp--Welch extractor recovers its unique native message;
for a far oracle, the knowledge predicate is false. Before each low fold, carry
both the current oracle predicate and the assertion that the running claim is
the Boolean sum of the recovered table times the public coefficient polynomial.
The following cases give the continuation argument.

* A false running scalar against a fixed recovered table survives a degree-two
  sumcheck round only if a nonzero degree-at-most-two residual vanishes at the
  fresh challenge: at most 2/|E| per round.
* At a new successor commitment, either that oracle is far (the false predicate
  persists), or it decodes to a fixed successor. A far-to-near transition, or a
  different successor to a near source, gives the disagreement bound above,
  except for the stated tensor event. Querying misses it with probability M.
* For q fixed opened rows, compression uses one alpha with powers alpha^j.
  A nonzero row-residual vector gives a nonzero polynomial of degree at most
  q-1. Its cancellation probability is (q-1)/|E|. Independent-weight degree-one
  accounting would be incorrect.
* The initial lambda, or a later glue beta, can hide a nonzero compressed
  constraint or cancel the old running error for at most one field value.
  Charge 1/|E| for each such mixer, even when the earlier error is arbitrary.
* The final vector is disclosed before its row queries and final sumcheck
  rounds. Its exact MLE gives a genuine final oracle evaluation. A remaining
  false scalar therefore rejects unless an already charged transition occurred.

One may prove the statement backwards from that last vector: either the next
oracle fails recovery, which is accounted by its continuation; or its recovered
table is fixed and the preceding edge is checked by the cases above. Conditioning
on tail acceptance is unnecessary: charge each local bad event unconditionally
at the fresh challenge that defines it, then union them. The native `proof.w`
must equal the independently evaluated final vector; it supplies no new freedom.
This is precisely where terminal-v4 repairs the earlier missing premise.

For R deeper roots, q_i=min(S,N_i), and mu_0 sumcheck rounds in total, the
conditional public-coin PCS error is bounded by

    sum_i M(N_i,k_i,q_i)
      + [ (nu_0-1)*N_0 + sum_{i>=1} nu_i*N_i
          + sum_i q_i + 2*mu_0 ] / 2^256.

Here sum(q_i-1) for alpha and R+1 for lambda/beta simplify to sum(q_i).
The statement is conditional on a paired first coordinate; an unpaired top
with nu fresh coordinates instead has nu*N in that first term. Other preceding
reductions must supply the top-point distribution and source oracle handle.

This is a block public-coin oracle knowledge argument. Its local predicates do
not, by themselves, prove the stronger per-oracle-query condition of a particular
QROM compiler for the actual counter-expanded rejection-sampling interface.

## Joint source-oracle extension

Let Y_i be the k original row oracles, let f_i be their low folds, and let H_i
be the restriction of the recovered shared H table to the assigned suffix
subcube. H is committed before *all* original row queries. Native layout
disjointness gives exact restriction identities and public suffix weights;
H outside those subcubes is irrelevant, so no unproved zero-padding constraint
is needed for soundness.

For each i and queried row j define the fixed residual

    e_ij = encode(H_i)[query_ij] - f_i[query_ij],
    delta_i = H_i(point_i.high) - value_i,
    D_i = lambda_i*delta_i + sum_j alpha_i^j * e_ij.

The native joint sumcheck is exactly the assertion sum_i gamma_i*D_i=0.
The verifier evaluates its coefficient polynomial with the actual basis row and
suffix factor. All alpha/lambda/gamma draws occur with no intervening prover
message, so their interactive joint distribution is independent uniform fields
despite the interleaved draw order in the code. Conditional on all D_i, a nonzero
D vector cancels under the gamma mix with probability at most 1/|E|.

Each far source contributes its theta_i*N_i/|E| event; a near source with wrong
H_i has the same query bound M. Nonzero row residuals can cancel in alpha only
with (q_i-1)/|E|. A false evaluation can cancel under lambda for at most one
value, independently of the row term. Conservatively union across tables. If
the combined scalar remains false against the recovered H, joint sumcheck adds
2*log2(|H|)/|E|. Its terminal value is tied by the exact pair map to the single
canonical Ligerito proof of H; include that proof's complete error above.

Consequently the extra joint algebraic term is

    [sum_i(q_i-1) + k + 1 + 2*log2(|H|)]/2^256
      = [sum_i q_i + 1 + 2*log2(|H|)]/2^256,

in addition to the source query/tensor terms and the shared terminal error.
This excludes each table's previous Mosaic batching and ring switching.
Recovery returns each original near native message, not merely their random
linear combination. Correctness of all evaluation claims follows from the
same argument; native joint reconstruction checks the stronger exact subcube
relation and demonstrates that unused H entries need not be zero.

## Exact boundary of this result

The native reconstruction checks roots of the supplied *whole* row arrays,
unique-radius decoding, original claimed values and shared subcube restrictions.
Its runtime inherits O(width*N^3) field work and O(N^2+width*N) storage per
oracle. It adds no production prover/verifier work or proof bytes.

Still required for the full certificate: extraction of suitable immutable row
oracles from actual Merkle/hash access; adaptive preprocessing/instance handling;
all C3 reduction prefix relations, virtual consumers and witness reconstruction;
the actual sampler/counter mapping to a named ROM/QROM compiler; the compiler's
complete constants/resource dependence. A compiler cannot be applied by adding
an unnamed hash term to the displayed interactive error.
